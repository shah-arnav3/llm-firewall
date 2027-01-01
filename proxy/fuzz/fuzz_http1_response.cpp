// Fuzz target: Http1Parser in response mode, which covers bodies delimited by length,
// by chunks and by connection close (SSE), 1xx and 101 responses, and responses to HEAD.
// The first byte announces up to three requests (bits 0-1) and which of them were HEAD
// (bits 2-4); the second picks where the rest is cut, so responses arrive in two feeds.
// The checks are in http1_fuzz.hpp.

#include <cstddef>
#include <cstdint>

#include "http1_fuzz.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  llmfw::fuzz::Input input(data, size);
  const std::uint8_t flags = input.take();
  const auto [first, second] = input.split(input.take());
  llmfw::fuzz::CheckedEvents events(size);
  llmfw::Http1Parser parser(llmfw::Http1Mode::kResponse, events);
  for (unsigned i = 0; i < (flags & 3U); ++i) {
    parser.expectResponse(((flags >> (2U + i)) & 1U) != 0);
  }
  llmfw::fuzz::feedAll(parser, {first, second}, false);
  return 0;
}
