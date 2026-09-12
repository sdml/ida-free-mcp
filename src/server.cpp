#ifndef IDA_MCP_TESTING
#include "ida_pre.h"
#endif

#include "server.h"

#include <httplib.h>

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdio>
#include <random>
#include <sstream>
#include <thread>

#ifndef IDA_MCP_TESTING
#include <kernwin.hpp>
#define LOG_MSG(fmt, ...) msg(fmt, ##__VA_ARGS__)
#else
#define LOG_MSG(fmt, ...) std::printf(fmt, ##__VA_ARGS__)
#endif

namespace server {

// ═══════════════════════════════════════════════════════════════════
// UUID generation
// ═══════════════════════════════════════════════════════════════════

static std::string uuid_v4() {
    thread_local std::random_device rd;
    thread_local std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 15);

    const char hex[] = "0123456789abcdef";
    std::string uuid = "xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx";
    for (auto& c : uuid) {
        if (c == 'x') c = hex[dist(gen)];
        else if (c == 'y') c = hex[(dist(gen) & 0x3) | 0x8];
    }
    return uuid;
}

// ═══════════════════════════════════════════════════════════════════
// HTTP helpers
// ═══════════════════════════════════════════════════════════════════

static std::string lowercase(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(),
        [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}

static bool header_has_media_type(const std::string& header, const std::string& media_type) {
    std::istringstream values(lowercase(header));
    std::string value;
    const std::string expected = lowercase(media_type);
    while (std::getline(values, value, ',')) {
        const auto start = value.find_first_not_of(" \t");
        if (start == std::string::npos) continue;
        const auto end = value.find_first_of("; \t", start);
        if (value.substr(start, end == std::string::npos ? end : end - start) == expected) {
            return true;
        }
    }
    return false;
}

static std::set<std::string> request_extensions(const httplib::Request& req) {
    std::set<std::string> extensions;
    if (!req.has_param("ext")) return extensions;

    std::istringstream values(req.get_param_value("ext"));
    std::string value;
    while (std::getline(values, value, ',')) {
        const auto start = value.find_first_not_of(" \t");
        const auto end = value.find_last_not_of(" \t");
        if (start != std::string::npos) {
            extensions.insert(value.substr(start, end - start + 1));
        }
    }
    return extensions;
}

static void set_http_error(httplib::Response& res, int status, const std::string& message) {
    res.status = status;
    res.set_content(message + "\n", "text/plain; charset=utf-8");
}

// ═══════════════════════════════════════════════════════════════════
// McpHttpServer
// ═══════════════════════════════════════════════════════════════════

McpHttpServer::McpHttpServer(mcp::McpProtocol& protocol)
    : protocol_(protocol) {}

McpHttpServer::~McpHttpServer() {
    stop();
}

bool McpHttpServer::start(const std::string& host, int port, int max_retries) {
    if (running_.load()) {
        LOG_MSG("[MCP] Server is already running\n");
        return false;
    }

    // Try successive ports until one binds successfully.
    // A failed bind_to_port() marks the httplib::Server as decommissioned,
    // so we must create a fresh instance for each attempt.
    const int attempts = port == 0 ? 1 : max_retries + 1;
    for (int attempt = 0; attempt < attempts; ++attempt) {
        int try_port = port + attempt;
        const int requested_port = try_port;

        server_ = std::make_unique<httplib::Server>();
        setup_routes();

        if (port == 0) {
            try_port = server_->bind_to_any_port(host);
        } else if (!server_->bind_to_port(host, try_port)) {
            try_port = -1;
        }

        if (try_port < 0) {
            if (attempt + 1 < attempts) {
                LOG_MSG("[MCP] Port %d in use, trying %d...\n",
                        requested_port, requested_port + 1);
            }
            server_.reset();
            continue;
        }

        // Bind succeeded
        port_ = try_port;
        running_.store(true);

        server_thread_ = std::thread([this, host, try_port]() {
            LOG_MSG("[MCP] Server v%s started on port %d:\n",
                    protocol_.version().c_str(), try_port);
            LOG_MSG("  Streamable HTTP: http://%s:%d/mcp\n", host.c_str(), try_port);
            LOG_MSG("  SSE: http://%s:%d/sse\n", host.c_str(), try_port);

            if (!server_->listen_after_bind()) {
                if (running_.load()) {
                    LOG_MSG("[MCP] Server listen failed on %s:%d\n",
                            host.c_str(), try_port);
                }
            }
            running_.store(false);
        });

        // Give the server a moment to start listening
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        return running_.load();
    }

    LOG_MSG("[MCP] Failed to bind to any port in range %d-%d\n",
            port, port + max_retries);
    return false;
}

void McpHttpServer::stop() {
    if (!running_.load() && !server_ && !server_thread_.joinable()) return;

    running_.store(false);

    // Close all SSE connections
    {
        std::lock_guard<std::mutex> lock(sse_mutex_);
        for (auto& [id, conn] : sse_connections_) {
            conn->alive.store(false);
            conn->wake.notify_all();
        }
        sse_connections_.clear();
    }

    if (server_) {
        server_->stop();
    }

    if (server_thread_.joinable()) {
        server_thread_.join();
    }

    server_.reset();
    LOG_MSG("[MCP] Server stopped\n");
}

bool McpHttpServer::is_cors_allowed(const std::string& origin) const {
    if (origin.empty()) return false;

    auto scheme_end = origin.find("://");
    if (scheme_end == std::string::npos) return false;

    std::string authority = origin.substr(scheme_end + 3);
    const auto delimiter = authority.find_first_of("/?#");
    if (delimiter != std::string::npos) authority.resize(delimiter);

    std::string hostname;
    if (!authority.empty() && authority.front() == '[') {
        const auto close = authority.find(']');
        if (close == std::string::npos) return false;
        hostname = authority.substr(1, close - 1);
    } else {
        const auto colon = authority.rfind(':');
        hostname = colon == std::string::npos ? authority : authority.substr(0, colon);
    }
    hostname = lowercase(hostname);

    return hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1";
}

void McpHttpServer::setup_routes() {
    auto validate_origin = [this](const httplib::Request& req,
                                  httplib::Response& res) -> bool {
        const std::string origin = req.get_header_value("Origin");
        if (origin.empty()) return true;
        if (!is_cors_allowed(origin)) {
            set_http_error(res, 403, "Forbidden: invalid Origin");
            return false;
        }
        res.set_header("Access-Control-Allow-Origin", origin);
        res.set_header("Vary", "Origin");
        return true;
    };

    auto validate_streamable_post = [validate_origin](const httplib::Request& req,
                                                       httplib::Response& res) -> bool {
        if (!validate_origin(req, res)) return false;

        const std::string content_type = req.get_header_value("Content-Type");
        if (!content_type.empty() &&
            !header_has_media_type(content_type, "application/json")) {
            set_http_error(res, 415, "Unsupported Media Type: expected application/json");
            return false;
        }

        const std::string accept = req.get_header_value("Accept");
        if (!header_has_media_type(accept, "application/json") ||
            !header_has_media_type(accept, "text/event-stream")) {
            set_http_error(res, 406,
                "Not Acceptable: Accept must include application/json and text/event-stream");
            return false;
        }

        const std::string version = req.get_header_value("MCP-Protocol-Version");
        if (!version.empty() && !mcp::McpProtocol::is_supported_protocol_version(version)) {
            set_http_error(res, 400, "Bad Request: unsupported MCP-Protocol-Version");
            return false;
        }
        return true;
    };
    // ── OPTIONS (CORS preflight) ────────────────────────────────
    server_->Options(".*", [validate_origin](const httplib::Request& req,
                                              httplib::Response& res) {
        if (!validate_origin(req, res)) return;
        res.set_header("Access-Control-Allow-Methods", "POST, GET, DELETE, OPTIONS");
        res.set_header("Access-Control-Allow-Headers",
            "Content-Type, Accept, X-Requested-With, MCP-Session-Id, MCP-Protocol-Version");
        if (req.get_header_value("Access-Control-Request-Private-Network") == "true") {
            res.set_header("Access-Control-Allow-Private-Network", "true");
        }
        res.status = 204;
    });

    // ── POST /mcp (Streamable HTTP) ────────────────────────────
    server_->Post("/mcp", [this, validate_streamable_post](const httplib::Request& req,
                                                            httplib::Response& res) {
        if (!validate_streamable_post(req, res)) return;

        // Body size limit (10MB)
        if (req.body.size() > 10 * 1024 * 1024) {
            set_http_error(res, 413, "Payload Too Large: exceeds 10485760 bytes");
            return;
        }

        // Parse extensions
        protocol_.set_enabled_extensions(request_extensions(req));

        // Dispatch
        auto response = protocol_.registry().dispatch(req.body);

        if (!response.has_value()) {
            // Accepted JSON-RPC notifications and responses have no HTTP body.
            res.status = 202;
        } else {
            res.status = 200;
            res.set_content(response->dump(), "application/json");
        }
    });

    // This server does not initiate server-to-client messages on /mcp.
    server_->Get("/mcp", [validate_origin](const httplib::Request& req,
                                           httplib::Response& res) {
        if (!validate_origin(req, res)) return;
        res.status = 405;
        res.set_header("Allow", "POST, OPTIONS");
    });

    // Streamable HTTP sessions are not allocated, so explicit termination is unsupported.
    server_->Delete("/mcp", [validate_origin](const httplib::Request& req,
                                               httplib::Response& res) {
        if (!validate_origin(req, res)) return;
        res.status = 405;
        res.set_header("Allow", "POST, OPTIONS");
    });

    // ── GET /sse (SSE transport) ────────────────────────────────
    server_->Get("/sse", [this, validate_origin](const httplib::Request& req,
                                                 httplib::Response& res) {
        if (!validate_origin(req, res)) return;

        auto conn = std::make_shared<SseConnection>();
        conn->session_id = uuid_v4();

        {
            std::lock_guard<std::mutex> lock(sse_mutex_);
            sse_connections_[conn->session_id] = conn;
        }

        res.set_header("Cache-Control", "no-cache");
        res.set_header("Connection", "keep-alive");

        // Use chunked content provider for SSE
        res.set_chunked_content_provider(
            "text/event-stream",
            [this, conn](size_t offset, httplib::DataSink& sink) -> bool {
                // Send endpoint event first (on first call, offset == 0)
                if (offset == 0) {
                    std::string event = "event: endpoint\ndata: /sse?session=" +
                                        conn->session_id + "\n\n";
                    if (!sink.write(event.data(), event.size())) return false;
                }

                // Deliver queued JSON-RPC messages and keep the stream alive.
                while (conn->alive.load() && running_.load()) {
                    std::string message;
                    {
                        std::unique_lock<std::mutex> lock(conn->mutex);
                        conn->wake.wait_for(lock, std::chrono::seconds(30), [&conn] {
                            return !conn->messages.empty() || !conn->alive.load();
                        });
                        if (!conn->messages.empty()) {
                            message = std::move(conn->messages.front());
                            conn->messages.pop_front();
                        }
                    }

                    const std::string event = message.empty()
                        ? ": ping\n\n"
                        : "event: message\ndata: " + message + "\n\n";
                    if (!sink.write(event.data(), event.size())) break;
                }
                return false; // Close connection
            },
            [this, conn](bool) {
                // Cleanup on disconnect
                conn->alive.store(false);
                conn->wake.notify_all();
                std::lock_guard<std::mutex> lock(sse_mutex_);
                sse_connections_.erase(conn->session_id);
            }
        );
    });

    // ── POST /sse?session=X (SSE request) ───────────────────────
    server_->Post("/sse", [this, validate_origin](const httplib::Request& req,
                                                  httplib::Response& res) {
        if (!validate_origin(req, res)) return;

        if (!req.has_param("session")) {
            set_http_error(res, 400, "Missing ?session for SSE POST");
            return;
        }

        const std::string session_id = req.get_param_value("session");
        std::shared_ptr<SseConnection> connection;
        {
            std::lock_guard<std::mutex> lock(sse_mutex_);
            auto it = sse_connections_.find(session_id);
            if (it != sse_connections_.end() && it->second->alive.load()) {
                connection = it->second;
            }
        }
        if (!connection) {
            set_http_error(res, 404, "SSE session not found");
            return;
        }

        // Parse extensions
        protocol_.set_enabled_extensions(request_extensions(req));

        // Dispatch
        auto response = protocol_.registry().dispatch(req.body);

        // Send the JSON-RPC response through the established SSE stream.
        if (response.has_value()) {
            {
                std::lock_guard<std::mutex> lock(connection->mutex);
                connection->messages.push_back(response->dump());
            }
            connection->wake.notify_one();
        }

        // Legacy HTTP+SSE accepts the POST separately from stream delivery.
        res.status = 202;
    });

    // ── GET /output/{id}.json (download cached output) ──────────
    server_->Get(R"(/output/([a-f0-9\-]+)\.json)",
        [this, validate_origin](const httplib::Request& req, httplib::Response& res) {
        if (!validate_origin(req, res)) return;

        std::string output_id = req.matches[1];
        json cached = protocol_.get_cached_output(output_id);

        if (cached.is_null()) {
            res.status = 404;
            res.set_content("Output not found\n", "text/plain");
            return;
        }

        res.status = 200;
        res.set_content(cached.dump(2), "application/json");
    });

    // ── 404 catch-all ───────────────────────────────────────────
    server_->set_error_handler([](const httplib::Request&, httplib::Response& res) {
        if (res.status == 404 && res.body.empty()) {
            res.set_content("Not Found\n", "text/plain");
        }
    });
}

} // namespace server
