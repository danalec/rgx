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
  version "0.6.0"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.6.0/rgx-v0.6.0-aarch64-macos.tar.gz"
      sha256 "8138dcdd1c419fd54f3821134ec54b990a47f3d97cd99bbc466460b3869eb798"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.6.0/rgx-v0.6.0-x86_64-macos.tar.gz"
      sha256 "e738ff88e3e4c584b155ddc7d4fc56dbaef60d70c46949be7537a75a54c2c6b9"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.6.0/rgx-v0.6.0-aarch64-linux.tar.gz"
      sha256 "825451d7207be72b64453b86d92da318d80b2eed1783234d9cc04d4f5c320e18"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.6.0/rgx-v0.6.0-x86_64-linux-gnu.tar.gz"
      sha256 "1aa65fbc528371ddddc644d647a14aa7fa2f74eb8f2f76eca416988a14801e07"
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
