{
  description = "rgx — full-text search inside PDFs, Office documents, archives, 3D models, LLM checkpoints, databases and e-mail";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    {
      self,
      nixpkgs,
    }:
    let
      version = "0.1.18";
      base = "https://github.com/danalec/rgx/releases/download/rgx-v${version}";

      # Nixpkgs 26.11 dropped x86_64-darwin; Intel macOS remains available via
      # the GitHub release tarball and Homebrew.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      # One release asset per platform. The digests are the SHA-256 of the
      # archive itself, in SRI form, as published on the release.
      assets = {
        x86_64-linux = {
          file = "rgx-v${version}-x86_64-linux-gnu.tar.gz";
          hash = "sha256-hneMZuS6/KmTAdQPEfIqYtvW7BtSUKYE4NNN1654cnM=";
        };
        aarch64-linux = {
          file = "rgx-v${version}-aarch64-linux.tar.gz";
          hash = "sha256-EJUv7J/z3/dW25x/9wqgx8t8+iBwIjUdiBokKLpA5ao=";
        };
        aarch64-darwin = {
          file = "rgx-v${version}-aarch64-macos.tar.gz";
          hash = "sha256-tlMp8UUH9L5NfNFaKdUhW3IBR0GIfau4435lWlhJg9s=";
        };
      };

      # Instruction-set tuned builds. They are not the default: the portable
      # build already selects its kernels at runtime, and these raise the
      # compiler's baseline for CPUs that have the features.
      tuned = {
        x86_64-linux = {
          rgx-search-avx2 = {
            file = "rgx-v${version}-avx2-linux.tar.gz";
            hash = "sha256-XrZmmzFK8zlPgwD1Wd33dOYBL7JyOODCV37Bcayvk44=";
          };
          rgx-search-znver4 = {
            file = "rgx-v${version}-znver4-linux.tar.gz";
            hash = "sha256-Js8GVnhJQbdNPbqO8ytk5As8Vg2Kk1X+q9MV6kN5YjY=";
          };
        };
      };

      # The statically linked musl build is a libc variant, not an ISA tier.
      # It does not go through autoPatchelfHook: there is no ELF interpreter
      # to rewrite on a static binary.
      musl = {
        x86_64-linux = {
          rgx-search-musl = {
            file = "rgx-v${version}-x86_64-linux-musl.tar.gz";
            hash = "sha256-cq9YrN965Uz3E8cspK/MJ7+vYm76TcrAMyCpDW2Iqg0=";
          };
        };
        aarch64-linux = {
          rgx-search-musl = {
            file = "rgx-v${version}-aarch64-linux-musl.tar.gz";
            hash = "sha256-rdFXiq+5+9/IBmNMCXGCaK02+473f/FIc/9mhzFeHvA=";
          };
        };
      };

      # The package is rgx-search, the name the project already uses on
      # crates.io and the AUR; the binary it installs is rgx.
      #
      # `static` says the archive holds a statically linked executable: there
      # is no ELF interpreter to rewrite, so autoPatchelfHook must not run on
      # it (it would fail looking for one).
      mkRgx =
        pkgs:
        {
          file,
          hash,
          static ? false,
        }:
        pkgs.stdenv.mkDerivation {
          pname = "rgx-search";
          inherit version;

          src = pkgs.fetchurl {
            url = "${base}/${file}";
            inherit hash;
          };

          # The archive holds a prebuilt ELF/Mach-O binary, so on Linux its
          # interpreter and shared-library paths have to be rewritten for the
          # Nix store -- unless it is a static binary, which has neither.
          nativeBuildInputs = pkgs.lib.optional (pkgs.stdenv.hostPlatform.isLinux && !static) pkgs.autoPatchelfHook;
          buildInputs = pkgs.lib.optional (pkgs.stdenv.hostPlatform.isLinux && !static) pkgs.stdenv.cc.cc.lib;

          sourceRoot = ".";
          dontBuild = true;
          dontFixup = pkgs.stdenv.hostPlatform.isDarwin;

          installPhase = ''
            runHook preInstall
            mkdir -p "$out/bin" "$out/share/doc/rgx" "$out/share/licenses/rgx"
            (
              cd */
              install -m755 rgx "$out/bin/rgx"
              for f in README.md MANUAL.md COPYING NOTICE LICENSE-APACHE; do
                if [ -f "$f" ]; then
                  install -m644 "$f" "$out/share/doc/rgx/$f"
                fi
              done
              for f in COPYING NOTICE LICENSE-APACHE; do
                if [ -f "$f" ]; then
                  install -m644 "$f" "$out/share/licenses/rgx/$f"
                fi
              done
            )
            runHook postInstall
          '';

          meta = with pkgs.lib; {
            description = "Search inside PDFs, Office documents, archives, 3D models, LLM checkpoints, databases and e-mail";
            longDescription = ''
              rgx is a line-oriented search tool that reads inside files: PDFs,
              Office documents, archives, 3D models, LLM checkpoints, databases,
              e-mail and media metadata. It keeps ripgrep's interface — the same
              flags and the same 0/1/2 exit codes — so it drops into an rg
              workflow unchanged. Every adapter runs in the search process: a
              byte slice in, searchable text out, with no subprocess per file.

              This package installs the binary published on the upstream
              release; the source lives at the homepage.
            '';
            homepage = "https://github.com/danalec/rgx";
            changelog = "https://github.com/danalec/rgx/releases/tag/rgx-v${version}";
            license = licenses.asl20;
            mainProgram = "rgx";
            sourceProvenance = [ sourceTypes.binaryNativeCode ];
            platforms = platforms.unix;
          };
        };

      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (
        pkgs:
        let
          sys = pkgs.stdenv.hostPlatform.system;
          mk = a: mkRgx pkgs a;
          portable = mk assets.${sys};
          tunedHere =
            if builtins.hasAttr sys tuned then
              builtins.mapAttrs (_: a: mk a) tuned.${sys}
            else
              { };
          muslHere =
            if builtins.hasAttr sys musl then
              builtins.mapAttrs (_: a: mk (a // { static = true; })) musl.${sys}
            else
              { };
        in
        {
          rgx-search = portable;
          default = portable;
        }
        // tunedHere
        // muslHere
      );

      apps = forAllSystems (pkgs: {
        default = {
          type = "app";
          program = "${self.packages.${pkgs.stdenv.hostPlatform.system}.default}/bin/rgx";
          meta.description = "Search inside PDFs, Office documents, archives, 3D models, LLM checkpoints, databases and e-mail";
        };
      });

      devShells = forAllSystems (pkgs: {
        default = pkgs.mkShell {
          packages = with pkgs; [
            cargo
            rustc
            rustfmt
            rust-analyzer
            clippy
            cargo-nextest
            mold
            pkg-config
          ];
        };
      });

      overlays.default = final: _prev: {
        rgx-search = self.packages.${final.stdenv.hostPlatform.system}.default;
      };

      checks = forAllSystems (
        pkgs:
        let
          rgx = self.packages.${pkgs.stdenv.hostPlatform.system}.default;
        in
        {
          smoke = pkgs.runCommand "rgx-smoke" { nativeBuildInputs = [ rgx ]; } ''
            export HOME=$TMPDIR
            rgx --version
            printf 'hello from nix\n' > "$TMPDIR/sample.txt"
            rgx nix "$TMPDIR/sample.txt" | grep -q 'hello from nix'
            touch "$out"
          '';
        }
      );
    };
}
