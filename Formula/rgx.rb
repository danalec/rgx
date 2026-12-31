# SPDX-License-Identifier: AGPL-3.0-only
# Homebrew formula for rgx (`danalec/homebrew-rgx`).
class Rgx < Formula
  desc "Search inside everything: PDFs, Office documents, archives, 3D models, checkpoints, databases, e-mail"
  homepage "https://github.com/danalec/rgx"
  license "AGPL-3.0-only"
  version "0.10.0"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.10.0/rgx-v0.10.0-aarch64-macos.tar.gz"
      sha256 "898daf1ce2b8a5ddcac7f11bf8795127fa0bddc0c96bd44d31f2d37260837bb4"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.10.0/rgx-v0.10.0-x86_64-macos.tar.gz"
      sha256 "0621f0092dae3158cbdd25663555c6cfbca89ab2db95fa7151b39c220db4b289"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.10.0/rgx-v0.10.0-aarch64-linux.tar.gz"
      sha256 "4f665f7567fa266fa6596f08436fbf3c2eeeb4c75e72b8174601784a88ff1a15"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.10.0/rgx-v0.10.0-x86_64-linux-gnu.tar.gz"
      sha256 "ac952cba9e93919f2ccc303512ded04003e4fe93c98fe312b06463c4c1a29e32"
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
