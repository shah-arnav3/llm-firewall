#pragma once
// Helpers shared by the fuzz targets.

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <utility>

namespace llmfw::fuzz {

/// Stops the run on a broken invariant. abort() is what both libFuzzer and the
/// standalone driver report as a crash, and it works in builds without assertions.
inline void require(bool ok) {
  if (!ok) {
    std::abort();
  }
}

/// Splits fuzz input into control bytes and the data that follows them.
class Input {
 public:
  Input(const std::uint8_t* data, std::size_t size) : bytes_(data, size) {}

  /// The next control byte, or 0 once the input is used up.
  std::uint8_t take() {
    if (bytes_.empty()) {
      return 0;
    }
    const std::uint8_t b = bytes_.front();
    bytes_ = bytes_.subspan(1);
    return b;
  }

  /// The rest of the input, split in two at a point chosen by `where` (0-255 maps to
  /// the start through the end), so targets see messages cut at any offset.
  std::pair<std::span<const std::uint8_t>, std::span<const std::uint8_t>> split(std::uint8_t where) const {
    const std::size_t at = bytes_.size() * where / 255;
    return {bytes_.first(at), bytes_.subspan(at)};
  }

  [[nodiscard]] std::span<const std::uint8_t> rest() const { return bytes_; }

 private:
  std::span<const std::uint8_t> bytes_;
};

}  // namespace llmfw::fuzz
