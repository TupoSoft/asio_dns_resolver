#include "soa_rdata.hpp"
#include "common.hpp"

#include <tuple>

auto tuposoft::asio::dns::tie_soa_rdata(const soa_rdata &rdata) {
    return std::tie(rdata.mname, rdata.rname, rdata.serial, rdata.refresh, rdata.retry, rdata.expire, rdata.minimum);
}

auto tuposoft::asio::dns::tag_invoke(boost::json::value_from_tag /*unused*/, boost::json::value &value,
                                     const soa_rdata &rdata) -> void {
    const auto &[mname, rname, serial, refresh, retry, expire, minimum] = rdata;

    value = {
            {"mname", mname}, {"rname", rname},   {"serial", serial},   {"refresh", refresh},
            {"retry", retry}, {"expire", expire}, {"minimum", minimum},
    };
}

auto tuposoft::asio::dns::operator==(const soa_rdata &lhs, const soa_rdata &rhs) -> bool {
    return tie_soa_rdata(lhs) == tie_soa_rdata(rhs);
}
