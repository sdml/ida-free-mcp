#ifndef IDA_MCP_TESTING
#include "ida_pre.h"
#endif

#include "dialog_suppress.h"

#ifndef IDA_MCP_TESTING

#include <idp.hpp>
#include <kernwin.hpp>
#include <atomic>
#include <stdexcept>
#include <string>
#include <utility>

namespace idasync {

// Reference count of active SuppressDialogs guards.
// When > 0, the UI hook auto-dismisses dialogs.
static std::atomic<int> g_suppress_count{0};
static RenameDialogInput* g_rename_input = nullptr;
static CommentDialogInput* g_comment_input = nullptr;

struct dialog_listener_t : public event_listener_t {
    ssize_t idaapi on_event(ssize_t code, va_list arguments) override {
        if (g_rename_input != nullptr) {
            if (code == ui_ask_str) {
                qstring* value = va_arg(arguments, qstring*);
                const int history = va_arg(arguments, int);
                if (value != nullptr && (history == HIST_IDENT || history == HIST_IDENT2)) {
                    *value = g_rename_input->requested_name_.c_str();
                    g_rename_input->prompt_seen_ = true;
                    return 1;
                }
            } else if (code == ui_mbox) {
                // IDA may display a warning for a successful stack-backed
                // local rename as well as for a rejected name. Record and
                // dismiss it; the refreshed pseudocode decides which occurred.
                g_rename_input->message_seen_ = true;
                msg("[MCP] Auto-dismissed local-rename message box\n");
                return 1;
            }
        }

        if (g_comment_input != nullptr) {
            if (code == ui_ask_str) {
                qstring* value = va_arg(arguments, qstring*);
                if (value != nullptr) {
                    *value = g_comment_input->comment_.c_str();
                    g_comment_input->prompt_seen_ = true;
                    return 1;
                }
            } else if (code == ui_ask_text) {
                qstring* answer = va_arg(arguments, qstring*);
                const size_t max_size = va_arg(arguments, size_t);
                if (answer != nullptr) {
                    std::string text = g_comment_input->comment_;
                    if (max_size > 0 && text.size() + 1 > max_size) {
                        text.resize(max_size - 1);
                    }
                    *answer = text.c_str();
                    g_comment_input->prompt_seen_ = true;
                    return 1;
                }
            } else if (code == ui_mbox) {
                g_comment_input->message_seen_ = true;
                msg("[MCP] Auto-dismissed pseudocode-comment message box\n");
                return 1;
            }
        }

        if (g_suppress_count.load(std::memory_order_relaxed) <= 0)
            return 0;

        switch (code) {
        case ui_mbox:
            // Suppress warning/info message boxes (e.g. "not found" from bin_search).
            msg("[MCP] Auto-dismissed dialog (ui_mbox) during tool execution\n");
            return 1;

        case ui_ask_buttons:
            // Auto-answer "Yes" to yes/no dialogs (ASKBTN_YES == 1).
            msg("[MCP] Auto-answered Yes to dialog (ui_ask_buttons) during tool execution\n");
            return 1;

        default:
            break;
        }
        return 0;
    }
};

static dialog_listener_t g_listener;
static bool g_hook_installed = false;

SuppressDialogs::SuppressDialogs() {
    g_suppress_count.fetch_add(1, std::memory_order_relaxed);
}

SuppressDialogs::~SuppressDialogs() {
    g_suppress_count.fetch_sub(1, std::memory_order_relaxed);
}

RenameDialogInput::RenameDialogInput(std::string requested_name)
    : requested_name_(std::move(requested_name)) {
    if (g_rename_input != nullptr) {
        throw std::logic_error("A pseudocode rename prompt is already active");
    }
    g_rename_input = this;
}

RenameDialogInput::~RenameDialogInput() {
    if (g_rename_input == this) g_rename_input = nullptr;
}

CommentDialogInput::CommentDialogInput(std::string comment)
    : comment_(std::move(comment)) {
    if (g_comment_input != nullptr) {
        throw std::logic_error("A pseudocode comment prompt is already active");
    }
    g_comment_input = this;
}

CommentDialogInput::~CommentDialogInput() {
    if (g_comment_input == this) g_comment_input = nullptr;
}

void install_dialog_hook() {
    if (!g_hook_installed) {
        hook_event_listener(HT_UI, &g_listener, nullptr);
        g_hook_installed = true;
    }
}

void uninstall_dialog_hook() {
    if (g_hook_installed) {
        unhook_event_listener(HT_UI, &g_listener);
        g_hook_installed = false;
    }
}

} // namespace idasync

#endif // !IDA_MCP_TESTING
