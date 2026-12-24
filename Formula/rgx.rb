# SPDX-License-Identifier: AGPL-3.0-only
# Homebrew formula for rgx (`danalec/homebrew-rgx`).
class Rgx < Formula
  desc "Search inside everything: PDFs, Office documents, archives, 3D models, checkpoints, databases, e-mail"
  homepage "https://github.com/danalec/rgx"
  license "AGPL-3.0-only"
  version "0.9.0"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.9.0/rgx-v0.9.0-aarch64-macos.tar.gz"
      sha256 "a90f4e5ad979d0e9c7c067b3d432da68585692555a200a489f8a60c101f92f48"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.9.0/rgx-v0.9.0-x86_64-macos.tar.gz"
      sha256 "ca840b83896bd50a41317c5f080941dd2f686cc17c9a42e5ee1a6e0a6f2824cf"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.9.0/rgx-v0.9.0-aarch64-linux.tar.gz"
      sha256 "83d69f39db8c85d8a1c709663515a4a8a471df058033a2905f4fa261c029c675"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.9.0/rgx-v0.9.0-x86_64-linux-gnu.tar.gz"
      sha256 "b466d14d59d837c5fa708a8d5635f063fdeb9b95a97b8fdfb54585d8d3241cdc"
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
