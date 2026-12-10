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
  version "0.1.17"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.1.17/rgx-v0.1.17-aarch64-macos.tar.gz"
      sha256 "10c0911397161b6f267e6c595acd7d0a7af991e856541fc19eb3f70092601c33"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.1.17/rgx-v0.1.17-x86_64-macos.tar.gz"
      sha256 "f5c63e01f2e4e85c467077d8b79edd3b1c5956306736f34aa9ab64137fd99e16"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.1.17/rgx-v0.1.17-aarch64-linux.tar.gz"
      sha256 "ca283f014a38a32bd5b53d1883a45fe04db9f1ce2dcc6c133c92bb396bb79464"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.1.17/rgx-v0.1.17-x86_64-linux-gnu.tar.gz"
      sha256 "b3410bb95f12af2d39085b9126a46a2f2006eec9e5ac1037c0e878882d647b3e"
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
