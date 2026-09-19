#pragma once

// Dialog auto-dismiss for MCP tool execution.
//
// IDA sometimes pops modal dialogs (warnings, yes/no prompts) during
// operations like bin_search(). These block the main thread and prevent
// MCP tool handlers from returning.
//
// SuppressDialogs is a RAII guard that activates a UI notification hook
// which intercepts and auto-answers these dialogs while active.

#ifndef IDA_MCP_TESTING

#include <atomic>
#include <string>

namespace idasync {

/// RAII guard: while alive, IDA dialogs are auto-dismissed.
/// Use in tool handlers that may trigger blocking dialogs.
class SuppressDialogs {
public:
    SuppressDialogs();
    ~SuppressDialogs();
    SuppressDialogs(const SuppressDialogs&) = delete;
    SuppressDialogs& operator=(const SuppressDialogs&) = delete;
};

/// Scoped semantic response for IDA's one-line identifier prompt. The
/// pseudocode Rename action uses this prompt internally; intercepting it keeps
/// automation inside IDA's UI API and avoids coordinates, OCR, and keystroke
/// timing.
class RenameDialogInput {
public:
    explicit RenameDialogInput(std::string requested_name);
    ~RenameDialogInput();
    RenameDialogInput(const RenameDialogInput&) = delete;
    RenameDialogInput& operator=(const RenameDialogInput&) = delete;

    bool prompt_seen() const { return prompt_seen_; }
    bool message_seen() const { return message_seen_; }

private:
    friend struct dialog_listener_t;

    std::string requested_name_;
    bool prompt_seen_ = false;
    bool message_seen_ = false;
};

/// Scoped semantic response for Hex-Rays comment prompts (ask_str HIST_CMT
/// and ask_text). Intercepting them keeps automation inside IDA's UI API.
class CommentDialogInput {
public:
    explicit CommentDialogInput(std::string comment);
    ~CommentDialogInput();
    CommentDialogInput(const CommentDialogInput&) = delete;
    CommentDialogInput& operator=(const CommentDialogInput&) = delete;

    bool prompt_seen() const { return prompt_seen_; }
    bool message_seen() const { return message_seen_; }

private:
    friend struct dialog_listener_t;

    std::string comment_;
    bool prompt_seen_ = false;
    bool message_seen_ = false;
};

/// Install the UI notification hook. Call once at plugin startup.
void install_dialog_hook();

/// Uninstall the UI notification hook. Call at plugin shutdown.
void uninstall_dialog_hook();

} // namespace idasync

#else // IDA_MCP_TESTING

namespace idasync {

class SuppressDialogs {
public:
    SuppressDialogs() = default;
    ~SuppressDialogs() = default;
    SuppressDialogs(const SuppressDialogs&) = delete;
    SuppressDialogs& operator=(const SuppressDialogs&) = delete;
};

class RenameDialogInput {
public:
    explicit RenameDialogInput(std::string) {}
    ~RenameDialogInput() = default;
    RenameDialogInput(const RenameDialogInput&) = delete;
    RenameDialogInput& operator=(const RenameDialogInput&) = delete;
    bool prompt_seen() const { return false; }
    bool message_seen() const { return false; }
};

class CommentDialogInput {
public:
    explicit CommentDialogInput(std::string) {}
    ~CommentDialogInput() = default;
    CommentDialogInput(const CommentDialogInput&) = delete;
    CommentDialogInput& operator=(const CommentDialogInput&) = delete;
    bool prompt_seen() const { return false; }
    bool message_seen() const { return false; }
};

inline void install_dialog_hook() {}
inline void uninstall_dialog_hook() {}

} // namespace idasync

#endif // IDA_MCP_TESTING
