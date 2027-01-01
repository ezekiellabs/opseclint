# Homebrew formula for opseclint (prebuilt binaries).
# Destination: ezekiellabs/homebrew-tap -> Formula/opseclint.rb
#   brew install ezekiellabs/tap/opseclint
class Opseclint < Formula
  desc "Analyze shell commands for ATT&CK techniques and detection coverage"
  homepage "https://github.com/ezekiellabs/opseclint"
  version "1.11.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/ezekiellabs/opseclint/releases/download/v#{version}/opseclint-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "7178222cc14f0eec7e6ea5c6bdecae189c39a0c8e2d2a5105ad746995543edd9"
    end
    on_intel do
      url "https://github.com/ezekiellabs/opseclint/releases/download/v#{version}/opseclint-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "b9ac913877914f065384347cb12b33f711cd756eb5007bcba6aa75cd99dca512"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/ezekiellabs/opseclint/releases/download/v#{version}/opseclint-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "ed73a2e2a8179778420a963d2eace5f7802bfc52ff01a7e3ad6e17767a747c56"
    end
  end

  def install
    # The archive nests the binaries in a single opseclint-v<version>-<target>/
    # directory; locate them explicitly so install works regardless of whether
    # Homebrew has descended into that sole top-level directory. The globs are
    # exact, so "**/opseclint" never picks up opseclint-mcp.
    bin.install Dir["**/opseclint"].first
    bin.install Dir["**/opseclint-mcp"].first
  end

  test do
    assert_match "opseclint #{version}", shell_output("#{bin}/opseclint --version")
    # opseclint-mcp speaks MCP on stdio and has no --version; an empty stdin
    # gives it a clean EOF, which is a successful session rather than an error.
    assert_predicate bin/"opseclint-mcp", :executable?
  end
end
