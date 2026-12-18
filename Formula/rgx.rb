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
  version "0.4.0"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.4.0/rgx-v0.4.0-aarch64-macos.tar.gz"
      sha256 "234447079a5cb51e5e22ea1b81b97c40e97f07e29c46427bb89d39b0556bdc16"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.4.0/rgx-v0.4.0-x86_64-macos.tar.gz"
      sha256 "cc4bcdb0c94d64e4107ff0966a37de2ce0a336bdb4c07b3af452ce4be3b99fc0"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.4.0/rgx-v0.4.0-aarch64-linux.tar.gz"
      sha256 "008632aa8f1e8bc46f654cd4d7f1f52db20e456d3013165e27c529bb909770d9"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.4.0/rgx-v0.4.0-x86_64-linux-gnu.tar.gz"
      sha256 "ef7c179f2064c5bf106209e8da14c615fec7eeed2837217d44ef9d205b999750"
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
