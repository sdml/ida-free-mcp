#pragma once

#include <cstdint>
#include <vector>

namespace pseudocode_lifecycle {

using ViewerToken = std::uintptr_t;

enum class Ownership {
    user_owned,
    mcp_temporary,
};

struct Candidate {
    ViewerToken token = 0;
    bool displays_requested_function = false;
};

struct Selection {
    ViewerToken token = 0;
    Ownership ownership = Ownership::user_owned;

    explicit operator bool() const { return token != 0; }
};

bool existed_before(const std::vector<ViewerToken>& before,
                    ViewerToken token);

/// Choose the exact requested-function viewer after hx:GenPseudo. Newly
/// created viewers are preferred over pre-existing viewers, and the current
/// viewer is preferred within the same ownership class. A caller waiting for
/// a new viewer can exclude pre-existing viewers.
Selection select_generated(const std::vector<ViewerToken>& before,
                           const std::vector<Candidate>& after,
                           ViewerToken current,
                           bool allow_user_owned = true);

/// Identify a viewer that appeared during a failed/partial generation so it
/// can still be cleaned up. Ambiguous sets are deliberately left untouched.
ViewerToken select_created_for_cleanup(
    const std::vector<ViewerToken>& before,
    const std::vector<ViewerToken>& after,
    ViewerToken current);

bool should_close(Ownership ownership, bool keep_open = false);

} // namespace pseudocode_lifecycle
