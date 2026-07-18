#include <doctest.h>

#include "mcp.h"
#include "server.h"

#include <httplib.h>

using json = nlohmann::json;

namespace {

httplib::Headers streamable_headers() {
    return {
        {"Accept", "application/json, text/event-stream"},
    };
}

json initialize_request(const std::string& version = "2025-11-25") {
    return {
        {"jsonrpc", "2.0"},
        {"id", 1},
        {"method", "initialize"},
        {"params", {
            {"protocolVersion", version},
            {"capabilities", json::object()},
            {"clientInfo", {{"name", "transport-test"}, {"version", "1.0"}}},
        }},
    };
}

struct TestServer {
    mcp::McpProtocol protocol{"transport-test", "1.0"};
    server::McpHttpServer server{protocol};

    TestServer() {
        if (!server.start("127.0.0.1", 0, 0)) {
            throw std::runtime_error("failed to start test MCP server");
        }
    }
};

} // namespace

TEST_SUITE("McpHttpServer") {

TEST_CASE("negotiates the requested supported protocol version") {
    TestServer running;
    httplib::Client client("127.0.0.1", running.server.port());

    auto response = client.Post("/mcp", streamable_headers(),
                                initialize_request().dump(), "application/json");
    REQUIRE(response);
    CHECK(response->status == 200);
    CHECK(response->get_header_value("Content-Type").find("application/json") == 0);

    const json body = json::parse(response->body);
    CHECK(body["result"]["protocolVersion"] == "2025-11-25");
    CHECK(body["result"]["capabilities"].contains("tools"));
    CHECK(body["result"]["capabilities"].contains("resources"));
    CHECK_FALSE(body["result"]["capabilities"].contains("prompts"));
}

TEST_CASE("falls back to the latest supported protocol version") {
    TestServer running;
    httplib::Client client("127.0.0.1", running.server.port());

    auto response = client.Post("/mcp", streamable_headers(),
                                initialize_request("2099-01-01").dump(), "application/json");
    REQUIRE(response);
    REQUIRE(response->status == 200);
    const json body = json::parse(response->body);
    CHECK(body["result"]["protocolVersion"] == mcp::McpProtocol::latest_protocol_version());
}

TEST_CASE("accepted notification has an empty HTTP response body") {
    TestServer running;
    httplib::Client client("127.0.0.1", running.server.port());
    const json notification = {
        {"jsonrpc", "2.0"},
        {"method", "notifications/initialized"},
    };

    auto response = client.Post("/mcp", streamable_headers(),
                                notification.dump(), "application/json");
    REQUIRE(response);
    CHECK(response->status == 202);
    CHECK(response->body.empty());
}

TEST_CASE("GET and DELETE on a non-streaming MCP endpoint return 405") {
    TestServer running;
    httplib::Client client("127.0.0.1", running.server.port());
    const httplib::Headers get_headers = {{"Accept", "text/event-stream"}};

    auto get_response = client.Get("/mcp", get_headers);
    REQUIRE(get_response);
    CHECK(get_response->status == 405);
    CHECK(get_response->get_header_value("Allow") == "POST, OPTIONS");

    auto delete_response = client.Delete("/mcp");
    REQUIRE(delete_response);
    CHECK(delete_response->status == 405);
    CHECK(delete_response->get_header_value("Allow") == "POST, OPTIONS");
}

TEST_CASE("validates Origin and protocol version headers") {
    TestServer running;
    httplib::Client client("127.0.0.1", running.server.port());

    auto invalid_origin_headers = streamable_headers();
    invalid_origin_headers.emplace("Origin", "https://attacker.example");
    auto invalid_origin = client.Post("/mcp", invalid_origin_headers,
                                      initialize_request().dump(), "application/json");
    REQUIRE(invalid_origin);
    CHECK(invalid_origin->status == 403);

    auto valid_origin_headers = streamable_headers();
    valid_origin_headers.emplace("Origin", "http://localhost:3000");
    auto valid_origin = client.Post("/mcp", valid_origin_headers,
                                    initialize_request().dump(), "application/json");
    REQUIRE(valid_origin);
    CHECK(valid_origin->status == 200);
    CHECK(valid_origin->get_header_value("Access-Control-Allow-Origin") ==
          "http://localhost:3000");

    auto invalid_version_headers = streamable_headers();
    invalid_version_headers.emplace("MCP-Protocol-Version", "2099-01-01");
    auto invalid_version = client.Post("/mcp", invalid_version_headers,
                                       initialize_request().dump(), "application/json");
    REQUIRE(invalid_version);
    CHECK(invalid_version->status == 400);
}

TEST_CASE("requires the Streamable HTTP Accept media types") {
    TestServer running;
    httplib::Client client("127.0.0.1", running.server.port());
    const httplib::Headers headers = {{"Accept", "application/json"}};

    auto response = client.Post("/mcp", headers,
                                initialize_request().dump(), "application/json");
    REQUIRE(response);
    CHECK(response->status == 406);
}

TEST_CASE("legacy SSE POST reads the session from parsed query parameters") {
    TestServer running;
    httplib::Client client("127.0.0.1", running.server.port());
    const json request = {
        {"jsonrpc", "2.0"},
        {"id", 2},
        {"method", "ping"},
        {"params", json::object()},
    };

    auto response = client.Post("/sse?session=missing", request.dump(), "application/json");
    REQUIRE(response);
    CHECK(response->status == 404);
    CHECK(response->body.find("session not found") != std::string::npos);
}

} // TEST_SUITE
