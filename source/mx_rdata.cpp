#include "mx_rdata.hpp"

#include <tuple>

namespace tuposoft::asio::dns {
    auto tie_mx_rdata(const mx_rdata &rdata) { return std::tie(rdata.preference, rdata.mx); }

    auto tag_invoke(boost::json::value_from_tag /*unused*/, boost::json::value &value, const mx_rdata &rdata) -> void {
        const auto &[preference, mx] = rdata;

        value = {
                {"preference", preference},
                {"mx", mx},
        };
    }

    auto operator==(const mx_rdata &first, const mx_rdata &second) -> bool {
        return tie_mx_rdata(first) == tie_mx_rdata(second);
    }
} // namespace tuposoft::asio::dns
