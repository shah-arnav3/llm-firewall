// Fuzz target: Http1Parser in request mode. The first byte's bit 0 makes each upgrade
// count as refused, so parsing carries on after it; the second byte picks where the
// rest is cut, so messages arrive in two feeds. The checks are in http1_fuzz.hpp.

#include <cstddef>
#include <cstdint>

#include "http1_fuzz.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  llmfw::fuzz::Input input(data, size);
  const bool resume_upgrades = (input.take() & 1U) != 0;
  const auto [first, second] = input.split(input.take());
  llmfw::fuzz::CheckedEvents events(size);
  llmfw::Http1Parser parser(llmfw::Http1Mode::kRequest, events);
  llmfw::fuzz::feedAll(parser, {first, second}, resume_upgrades);
  return 0;
}
