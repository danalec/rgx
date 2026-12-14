# SPDX-License-Identifier: Apache-2.0
#
# The Homebrew formula for rgx.
#
# The package is called rgx because that name is free in homebrew-core: the
# one that was taken was the crates.io one, which ships as rgx-search and
# installs the same binary.
#
# The URLs name the macOS and Linux archives Homebrew downloads, and the
# digest under a URL is the digest of the file that URL fetches. All of them
# are release data: scripts/push-github.sh rewrites the URLs, the digests and
# the version when it publishes those archives, and a rewrite that does not
# move is a refusal and not a warning.
class Rgx < Formula
  desc "Search inside everything: PDFs, Office documents, archives, 3D models, checkpoints, databases, e-mail"
  homepage "https://github.com/danalec/rgx"
  license "Apache-2.0"
  version "0.3.2"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.3.2/rgx-v0.3.2-aarch64-macos.tar.gz"
      sha256 "b7e049d9390db482333deae452a80758ac7f87578529f8a230a6d9035e2c7f54"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.3.2/rgx-v0.3.2-x86_64-macos.tar.gz"
      sha256 "1cbb8197111702e054535bd828036310bde187a2090d75379d506cea62fb3503"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.3.2/rgx-v0.3.2-aarch64-linux.tar.gz"
      sha256 "65cc6f57d0be3935dce2a3cafb54540430456d7dcd07515df419e67d52d9275c"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.3.2/rgx-v0.3.2-x86_64-linux-gnu.tar.gz"
      sha256 "ce38712e1edda72b18f5f4f3f2203c7ca326204e68eb7b969960571452740ca8"
    end
  end

  def install
    # The archive holds one directory named after the release, and the
    # binary inside it keeps the name it has everywhere else. The formula
    # does not depend on whether the extraction keeps that directory: the
    # binary is found wherever it is, and a file that is not there is a
    # failure said out loud rather than a formula that installs nothing.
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
