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
  version "0.1.18"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.1.18/rgx-v0.1.18-aarch64-macos.tar.gz"
      sha256 "b65329f14507f4be4d7cd15a29d5215b72014741887dabb8e37e655a584983db"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.1.18/rgx-v0.1.18-x86_64-macos.tar.gz"
      sha256 "9907eebec18982d2f24fb2bb6891a59c451edf609aa15f8d529d0652e6d7dde4"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.1.18/rgx-v0.1.18-aarch64-linux.tar.gz"
      sha256 "10952fec9ff3dff756db9c7ff70aa0c7cb7cfa207022351d881a2428ba40e5aa"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.1.18/rgx-v0.1.18-x86_64-linux-gnu.tar.gz"
      sha256 "86778c66e4bafca99301d40f11f22a62dbd6ec1b5250a604e0d34dd7ae787273"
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
  end

  test do
    (testpath / "invoice.txt").write("invoice\n")
    out = shell_output("#{bin}/rgx --count --no-filename invoice #{testpath}")
    assert_equal "1", out.strip
  end
end
