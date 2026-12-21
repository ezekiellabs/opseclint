# Homebrew formula for opseclint (prebuilt binaries).
# Destination: ezekiellabs/homebrew-tap -> Formula/opseclint.rb
#   brew install ezekiellabs/tap/opseclint
class Opseclint < Formula
  desc "Analyze shell commands for ATT&CK techniques and detection coverage"
  homepage "https://github.com/ezekiellabs/opseclint"
  version "1.10.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/ezekiellabs/opseclint/releases/download/v#{version}/opseclint-v#{version}-aarch64-apple-darwin.tar.gz"
      sha256 "8d359b016111add75530173c7c13c25fd198816ce93908ffb4c10d5e849aacd7"
    end
    on_intel do
      url "https://github.com/ezekiellabs/opseclint/releases/download/v#{version}/opseclint-v#{version}-x86_64-apple-darwin.tar.gz"
      sha256 "866ce2e3ac0c97a7c58b5b3c9b644b77ab6d53c8f32865570e7a7931874ec2fe"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/ezekiellabs/opseclint/releases/download/v#{version}/opseclint-v#{version}-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "b9f7d0556c08a7f290fb0bb26e8732f920c8622b58602e4cbdc6fe64e3b60390"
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
