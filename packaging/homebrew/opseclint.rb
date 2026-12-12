# Homebrew formula for opseclint (prebuilt binaries).
# Destination: ezekiellabs/homebrew-tap -> Formula/opseclint.rb
#   brew install ezekiellabs/tap/opseclint
class Opseclint < Formula
  desc "Analyze shell commands for ATT&CK techniques and detection coverage"
  homepage "https://github.com/ezekiellabs/opseclint"
  version "1.8.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/ezekiellabs/opseclint/releases/download/v#{version}/opseclint-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "7457c2e238ea840d0420b3b15cbe3f297cfb0f1f77246e02b723f31cb5556d9d"
    end
    on_intel do
      url "https://github.com/ezekiellabs/opseclint/releases/download/v#{version}/opseclint-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "0b26e633d7db1d0f05eec1193cf8146cf36c74ff46bdffd988f16116b60d2ad7"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/ezekiellabs/opseclint/releases/download/v#{version}/opseclint-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "3f1d091b1fccc2c53795793d7f2be19870e8226544bf25e686387d7e4ae7b32f"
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
