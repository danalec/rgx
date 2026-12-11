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
  version "0.2.1"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.2.1/rgx-v0.2.1-aarch64-macos.tar.gz"
      sha256 "3b7e654ac20d921d9718272cc143d1fb1e1962aaa7d06c38fbf09d7a52fcf0f5"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.2.1/rgx-v0.2.1-x86_64-macos.tar.gz"
      sha256 "16ea41ede522d00d4e97e2278fa6c779a52665fbee263954cd570690056b3912"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.2.1/rgx-v0.2.1-aarch64-linux.tar.gz"
      sha256 "5f92896038dc743be1fb3a5b41517156fae8942dcb0c9e58c00c3a2a86307d24"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.2.1/rgx-v0.2.1-x86_64-linux-gnu.tar.gz"
      sha256 "4808ece4c503f5d9734569e283d0938740e31eab43a028c0e5990dd9d1e0a5b6"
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
