#include "pseudocode_lifecycle.h"

#include <algorithm>

namespace pseudocode_lifecycle {

bool existed_before(const std::vector<ViewerToken>& before,
                    ViewerToken token) {
    return token != 0
        && std::find(before.begin(), before.end(), token) != before.end();
}

Selection select_generated(const std::vector<ViewerToken>& before,
                           const std::vector<Candidate>& after,
                           ViewerToken current,
                           bool allow_user_owned) {
    const auto select = [&](bool temporary, bool prefer_current) -> Selection {
        for (const Candidate& candidate : after) {
            if (!candidate.displays_requested_function) continue;
            const bool is_temporary = !existed_before(before, candidate.token);
            if (is_temporary != temporary) continue;
            if (prefer_current != (candidate.token == current)) continue;
            return {
                candidate.token,
                temporary ? Ownership::mcp_temporary : Ownership::user_owned,
            };
        }
        return {};
    };

    Selection result = select(true, true);
    if (!result) result = select(true, false);
    if (!result && allow_user_owned) {
        result = select(false, true);
        if (!result) result = select(false, false);
    }
    return result;
}

ViewerToken select_created_for_cleanup(
        const std::vector<ViewerToken>& before,
        const std::vector<ViewerToken>& after,
        ViewerToken current) {
    if (current != 0 && !existed_before(before, current)
        && std::find(after.begin(), after.end(), current) != after.end()) {
        return current;
    }

    ViewerToken only_created = 0;
    for (ViewerToken token : after) {
        if (existed_before(before, token)) continue;
        if (only_created != 0 && only_created != token) return 0;
        only_created = token;
    }
    return only_created;
}

bool should_close(Ownership ownership, bool keep_open) {
    return ownership == Ownership::mcp_temporary && !keep_open;
}

} // namespace pseudocode_lifecycle
