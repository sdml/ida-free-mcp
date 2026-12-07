#include "pseudocode_lifecycle.h"

#include <algorithm>

namespace pseudocode_lifecycle {

namespace {

bool is_open(const std::vector<ViewerToken>& open, ViewerToken token) {
    return token != 0 && std::find(open.begin(), open.end(), token) != open.end();
}

} // namespace

ViewerToken choose_navigation_target(const std::vector<ViewerToken>& open,
                                     ViewerToken mcp_viewer,
                                     ViewerToken current) {
    if (is_open(open, mcp_viewer)) return mcp_viewer;
    if (is_open(open, current)) return current;
    for (ViewerToken token : open) {
        if (token != 0) return token;
    }
    return 0;
}

ListingDecision judge_listing(ListingMatch match,
                              bool shows_prior_function,
                              bool can_wait) {
    switch (match) {
    case ListingMatch::requested:
        return ListingDecision::accept;
    case ListingMatch::substitute:
        if (shows_prior_function && can_wait) return ListingDecision::wait;
        return ListingDecision::accept;
    case ListingMatch::other:
    default:
        return can_wait ? ListingDecision::wait : ListingDecision::fail;
    }
}

} // namespace pseudocode_lifecycle
