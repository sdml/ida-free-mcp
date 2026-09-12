#pragma once

#include <cctype>
#include <string>

namespace version_stamp {

/// Semantic plugin version from VERSION: MAJOR.MINOR.PATCH, no letters.
inline bool is_semantic_version(const std::string& version) {
    size_t index = 0;
    auto take_number = [&]() -> bool {
        if (index >= version.size()
            || std::isdigit(static_cast<unsigned char>(version[index])) == 0) {
            return false;
        }
        while (index < version.size()
               && std::isdigit(static_cast<unsigned char>(version[index])) != 0) {
            ++index;
        }
        return true;
    };

    return take_number()
        && index < version.size() && version[index++] == '.'
        && take_number()
        && index < version.size() && version[index++] == '.'
        && take_number()
        && index == version.size();
}

/// In-progress build mark: empty, or one or more lowercase letters (`a`, `b`, `aa`).
inline bool is_build_letter(const std::string& suffix) {
    if (suffix.empty()) return true;
    for (char ch : suffix) {
        if (ch < 'a' || ch > 'z') return false;
    }
    return true;
}

/// Shown in IDA load messages, the Plugins menu, MCP initialize, and instance JSON.
inline std::string display_version(const std::string& version,
                                   const std::string& suffix) {
    return version + suffix;
}

/// Next local build letter. Empty -> a, z -> aa. VERSION is not changed.
inline std::string next_build_letter(const std::string& current) {
    if (current.empty()) return "a";

    std::string next = current;
    for (size_t i = next.size(); i-- > 0;) {
        if (next[i] < 'z') {
            ++next[i];
            return next;
        }
        next[i] = 'a';
    }
    return std::string("a") + next;
}

}  // namespace version_stamp
