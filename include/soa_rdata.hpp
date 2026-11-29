#pragma once

#include <boost/json/conversion.hpp>
#include <cstdint>
#include <string>

namespace tuposoft::asio::dns {
    struct soa_rdata {
        std::string mname;
        std::string rname;
        std::uint32_t serial;
        std::uint32_t refresh;
        std::uint32_t retry;
        std::uint32_t expire;
        std::uint32_t minimum;
    };

    auto tie_soa_rdata(const soa_rdata &);

    auto tag_invoke(boost::json::value_from_tag, boost::json::value &, const soa_rdata &) -> void;

    auto operator==(const soa_rdata &, const soa_rdata &) -> bool;
}; // namespace tuposoft::asio::dns
