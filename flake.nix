{
  description = "rgx — full-text search inside PDFs, Office documents, archives, 3D models, LLM checkpoints, databases and e-mail";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    {
      self,
      nixpkgs,
    }:
    let
      version = "0.10.0";
      base = "https://github.com/danalec/rgx/releases/download/rgx-v${version}";

      # Nixpkgs 26.11 dropped x86_64-darwin; Intel macOS remains available via
      # the GitHub release tarball and Homebrew.
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];

      # Prebuilt release tarballs and SRI SHA-256 digests.
      assets = {
        x86_64-linux = {
          file = "rgx-v${version}-x86_64-linux-gnu.tar.gz";
          hash = "sha256-rJUsup6TkZ8szDA1Et7QQAPk/pPJj+MSsGRjxMGinjI=";
        };
        aarch64-linux = {
          file = "rgx-v${version}-aarch64-linux.tar.gz";
          hash = "sha256-T2ZfdWf6Jm+mWW8IQ2+/PC7utMdecrgXRgF4Soj/GhU=";
        };
        aarch64-darwin = {
          file = "rgx-v${version}-aarch64-macos.tar.gz";
          hash = "sha256-iY2vHOK4pd3Kx/Eb+HlRJ/oL3cDJa9RNMfLTcmCDe7Q=";
        };
      };

      # Optional x86_64 microarchitecture-tuned builds (`avx2`, `znver4`).
      tuned = {
        x86_64-linux = {
          rgx-search-avx2 = {
            file = "rgx-v${version}-avx2-linux.tar.gz";
            hash = "sha256-QAfh1Yn2oGUPr92iQe4goEh09IHIygp0ZSiUXJxsqXQ=";
          };
          rgx-search-znver4 = {
            file = "rgx-v${version}-znver4-linux.tar.gz";
            hash = "sha256-IMV4PcfLuDD4v0jv/BzbtGARrtKYFT+IuGWySY6+HII=";
          };
        };
      };

      # Statically linked Linux musl variants (skip `autoPatchelfHook`).
      musl = {
        x86_64-linux = {
          rgx-search-musl = {
            file = "rgx-v${version}-x86_64-linux-musl.tar.gz";
            hash = "sha256-IFHJO5DwFwdhKGbChCNaQ9PjY+eCEKVE624Dz8308ZI=";
          };
        };
        aarch64-linux = {
          rgx-search-musl = {
            file = "rgx-v${version}-aarch64-linux-musl.tar.gz";
            hash = "sha256-ecnwYn3p5AV6kTQWuqGJ8//+Kbsc+aA/ec79G9nBldo=";
          };
        };
      };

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
              for f in README.md MANUAL.md COPYING NOTICE LICENSE-AGPL-3.0 LICENSE-COMMERCIAL.md; do
                if [ -f "$f" ]; then
                  install -m644 "$f" "$out/share/doc/rgx/$f"
                fi
              done
              for f in COPYING NOTICE LICENSE-AGPL-3.0 LICENSE-COMMERCIAL.md; do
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
            license = licenses.agpl3Only;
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
