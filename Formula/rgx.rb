# SPDX-License-Identifier: AGPL-3.0-only
# Homebrew formula for rgx (`danalec/homebrew-rgx`).
class Rgx < Formula
  desc "Search inside everything: PDFs, Office documents, archives, 3D models, checkpoints, databases, e-mail"
  homepage "https://github.com/danalec/rgx"
  license "AGPL-3.0-only"
  version "0.7.0"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.7.0/rgx-v0.7.0-aarch64-macos.tar.gz"
      sha256 "d42f2449aa6c9e78b51f78e10ad0433fa1f5197c67c6e05ca0d5d92e0d239f98"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.7.0/rgx-v0.7.0-x86_64-macos.tar.gz"
      sha256 "7c3aa09df95010e3ea7b29361fd6b19bf83dacd28908f063d1c4380047001b32"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.7.0/rgx-v0.7.0-aarch64-linux.tar.gz"
      sha256 "069a1dc73dde703d50236a4e3eda26f276df112aa6befec8718fa46e9b04e9d4"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.7.0/rgx-v0.7.0-x86_64-linux-gnu.tar.gz"
      sha256 "8cf297e2560e799c4fce59c53489b1b54ba9eab3525aafff4d278f43cf9ca63f"
    end
  end

  def install
    binary = Dir["rgx-v*/rgx"].first || Dir["rgx"].first
    raise "no rgx binary in the archive" if binary.nil?

    bin.install binary => "rgx"
    generate_completions_from_executable(bin/"rgx", "--completions")
  end

  test do
    (testpath / "invoice.txt").write("invoice\n")
    out = shell_output("#{bin}/rgx --count --no-filename invoice #{testpath}")
    assert_equal "1", out.strip
  end
end
