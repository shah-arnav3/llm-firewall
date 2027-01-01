// Fuzz target: WebSocketFrameDecoder. The first byte picks the sender (bit 0) and a
// small message cap (the other bits); the second picks where the rest is cut, so frames
// arrive in two feeds. Invariants: no payload exceeds the cap, truncated is set exactly
// when bytes were dropped, and once a feed fails every later feed fails the same way.

#include <cstddef>
#include <cstdint>
#include <string>

#include "fuzz_util.hpp"
#include "llmfw/websocket.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  llmfw::fuzz::Input input(data, size);
  const std::uint8_t flags = input.take();
  const auto sender = (flags & 1U) != 0 ? llmfw::WsSender::kClient : llmfw::WsSender::kServer;
  const std::size_t cap = flags >> 1U;
  const auto [first, second] = input.split(input.take());

  llmfw::WebSocketFrameDecoder decoder(sender, cap);
  const auto check = [cap](llmfw::WsMessage&& message) {
    llmfw::fuzz::require(message.payload.size() <= cap);
    llmfw::fuzz::require(message.truncated == (message.total_bytes > message.payload.size()));
  };
  const llmfw::WsDecodeResult a = decoder.feed(first, check);
  const llmfw::WsDecodeResult b = decoder.feed(second, check);
  if (a.status == llmfw::WsDecodeStatus::kError) {
    llmfw::fuzz::require(b.status == llmfw::WsDecodeStatus::kError && b.error == a.error);
  }
  return 0;
}
