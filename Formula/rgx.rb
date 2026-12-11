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
  version "0.2.0"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.2.0/rgx-v0.2.0-aarch64-macos.tar.gz"
      sha256 "20be789c8a1616b1bb11e2835c36de5c325b664c354c6294110e40b293d456d4"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.2.0/rgx-v0.2.0-x86_64-macos.tar.gz"
      sha256 "ab80b585251867bc67a697174838e055d2aad040b0a748ae25fd8fdc15527736"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.2.0/rgx-v0.2.0-aarch64-linux.tar.gz"
      sha256 "196b91c3323f3ddb158077854d79b41067ffb458c7a02ff09950b1d4c1255358"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.2.0/rgx-v0.2.0-x86_64-linux-gnu.tar.gz"
      sha256 "7120fbfb89814fa9fe6f5b61604450e7ffcc7ebe0a59f4007bfa95015693cfcc"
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
