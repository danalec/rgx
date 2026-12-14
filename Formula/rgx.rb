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
  version "0.3.3"

  on_macos do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.3.3/rgx-v0.3.3-aarch64-macos.tar.gz"
      sha256 "2762fb5bb9981cf079cc12d87466633f8b46642717e5ff65be1a05d13e3fcbd0"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.3.3/rgx-v0.3.3-x86_64-macos.tar.gz"
      sha256 "403a206275bad9f704e3364bb164c6b7d06bef104563c0f658954172132b7725"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.3.3/rgx-v0.3.3-aarch64-linux.tar.gz"
      sha256 "46a0edb84f6c50cd8b2f47fd3156d71b13c984c21215ac69d223e73deafb3835"
    end

    on_intel do
      url "https://github.com/danalec/rgx/releases/download/rgx-v0.3.3/rgx-v0.3.3-x86_64-linux-gnu.tar.gz"
      sha256 "31c9ef77cfd9e3ce31876348260cfcfc3fa70a016753e1a41e149221a0073382"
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
