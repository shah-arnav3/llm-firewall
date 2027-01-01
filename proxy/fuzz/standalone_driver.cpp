// A stand-in for libFuzzer's main(), for compilers without libFuzzer (Apple clang).
// It runs the target on every file given, directories included, then on -runs=N
// random mutations of those files (random bytes if there are none), seeded by -seed=S
// so a failing run can be repeated. It has no coverage feedback, so it finds less than
// libFuzzer does; build under LLMFW_SANITIZE so memory errors stop the run.
//
//   fuzz_target [-runs=N] [-seed=S] [-max_len=L] [file or directory ...]

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <random>
#include <string>
#include <string_view>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size);

namespace {

using Bytes = std::vector<std::uint8_t>;

void run(const Bytes& input) {
  LLVMFuzzerTestOneInput(input.data(), input.size());
}

Bytes readFile(const std::filesystem::path& path) {
  std::ifstream in(path, std::ios::binary);
  return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/// One random edit: flip, set, insert or erase a byte, or append part of another input.
void mutate(Bytes& input, const std::vector<Bytes>& corpus, std::mt19937_64& rng, std::size_t max_len) {
  auto pick = [&rng](std::size_t n) { return std::uniform_int_distribution<std::size_t>(0, n - 1)(rng); };
  const auto byte = static_cast<std::uint8_t>(pick(256));
  switch (pick(5)) {
    case 0: if (!input.empty()) input[pick(input.size())] ^= static_cast<std::uint8_t>(1U << pick(8)); break;
    case 1: if (!input.empty()) input[pick(input.size())] = byte; break;
    case 2: input.insert(input.begin() + static_cast<std::ptrdiff_t>(pick(input.size() + 1)), byte); break;
    case 3: if (!input.empty()) input.erase(input.begin() + static_cast<std::ptrdiff_t>(pick(input.size()))); break;
    default: {
      const Bytes& other = corpus[pick(corpus.size())];
      const std::size_t from = other.empty() ? 0 : pick(other.size());
      input.insert(input.end(), other.begin() + static_cast<std::ptrdiff_t>(from), other.end());
    }
  }
  if (input.size() > max_len) {
    input.resize(max_len);
  }
}

}  // namespace

int main(int argc, char** argv) {
  std::size_t runs = 0;
  std::uint64_t seed = 1;
  std::size_t max_len = 4096;
  std::vector<Bytes> corpus;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg = argv[i];
    if (arg.starts_with("-runs=")) {
      runs = std::stoull(std::string(arg.substr(6)));
    } else if (arg.starts_with("-seed=")) {
      seed = std::stoull(std::string(arg.substr(6)));
    } else if (arg.starts_with("-max_len=")) {
      max_len = std::max<std::size_t>(1, std::stoull(std::string(arg.substr(9))));
    } else if (arg.starts_with("-")) {
      std::fprintf(stderr, "ignoring unknown flag %s\n", argv[i]);
    } else if (std::filesystem::is_directory(arg)) {
      for (const auto& entry : std::filesystem::recursive_directory_iterator(arg)) {
        if (entry.is_regular_file()) {
          corpus.push_back(readFile(entry.path()));
        }
      }
    } else {
      corpus.push_back(readFile(arg));
    }
  }
  for (const Bytes& input : corpus) {
    run(input);
  }
  const std::size_t replayed = corpus.size();
  if (corpus.empty()) {
    corpus.emplace_back();
  }
  std::mt19937_64 rng(seed);
  for (std::size_t i = 0; i < runs; ++i) {
    Bytes input = corpus[std::uniform_int_distribution<std::size_t>(0, corpus.size() - 1)(rng)];
    const auto edits = std::uniform_int_distribution<int>(1, 8)(rng);
    for (int e = 0; e < edits; ++e) {
      mutate(input, corpus, rng, max_len);
    }
    run(input);
  }
  std::printf("ran %zu corpus inputs and %zu mutations, seed %llu\n", replayed, runs,
              static_cast<unsigned long long>(seed));
  return 0;
}
