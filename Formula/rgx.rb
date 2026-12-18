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
  version "0.5.0"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.5.0/rgx-v0.5.0-aarch64-macos.tar.gz"
      sha256 "0b0489c95c1808f7b380cbe5cdbf0d3f440a8f4313a6a323bd4ee8b46d9e25e2"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.5.0/rgx-v0.5.0-x86_64-macos.tar.gz"
      sha256 "6d07005872d6b3cf6c7ad25235ca77177821a8639df6a3d3d7cd8b9b17d173db"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.5.0/rgx-v0.5.0-aarch64-linux.tar.gz"
      sha256 "9a43c1a367b362599fb940fc51f95416cf355778a247d13782960aa5368ac0d8"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.5.0/rgx-v0.5.0-x86_64-linux-gnu.tar.gz"
      sha256 "744dbd562d9666593771c6a73a1e9b2d114afae6eee6fb9596aae6fdcdf0a2b5"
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
