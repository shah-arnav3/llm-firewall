// Fuzz target: parseProxyRequest (the CONNECT head a client sends first), then
// HostScope::normalizeHost on any host it accepts. Invariants: a complete head lies
// within the input, and a CONNECT has a host and a port.

#include <cstddef>
#include <cstdint>
#include <span>

#include "fuzz_util.hpp"
#include "llmfw/connect_handler.hpp"
#include "llmfw/host_scope.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  llmfw::ProxyRequest request;
  if (llmfw::parseProxyRequest(std::span(data, size), request) != llmfw::ProxyRequestParse::kComplete) {
    return 0;
  }
  llmfw::fuzz::require(request.head_bytes <= size && request.head_bytes <= llmfw::kMaxProxyRequestHeadBytes);
  if (request.kind == llmfw::ProxyRequestKind::kConnect) {
    llmfw::fuzz::require(!request.host.empty() && request.port != 0);
    (void)llmfw::HostScope::normalizeHost(request.host);
  }
  return 0;
}
