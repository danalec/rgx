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
  version "0.2.2"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.2.2/rgx-v0.2.2-aarch64-macos.tar.gz"
      sha256 "144bab0de079921364a4183452aa1e950dc87bdf1538af7f04cbd20e12719f8d"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.2.2/rgx-v0.2.2-x86_64-macos.tar.gz"
      sha256 "16c8c9a4321de7314987331bac4897ddd7d8dad5b36c652262baa8894b37f480"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.2.2/rgx-v0.2.2-aarch64-linux.tar.gz"
      sha256 "278559ad9f5c2764180c33c707da51a82a811b6b336ea3b4c95d9d1b84bda574"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.2.2/rgx-v0.2.2-x86_64-linux-gnu.tar.gz"
      sha256 "6be3beb091c726d68db19d1f8b684a010de49f6cd4f7f84a5dc571117bc47002"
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
