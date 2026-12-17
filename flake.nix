{
  description = "kettles — C23 Linux 6.18 raw io_uring kTLS handshake engine for NFSv4 (RFC 9289)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    tracy-flake = {
      url = "github:Quince-Pie/tracy-flake/v0.15.0";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    { nixpkgs, tracy-flake, ... }:
    let
      # Static attrset avoids list allocation, map, and forcing nixpkgs.lib;
      # mold and wild target ELF on Linux.
      forAllSystems = f: {
        x86_64-linux = f "x86_64-linux";
        aarch64-linux = f "aarch64-linux";
      };

      treefmtToml = builtins.toFile "treefmt.toml" ''
        tree-root-file = "flake.nix"
        on-unmatched = "info"

        [formatter.nixfmt]
        command = "nixfmt"
        includes = ["*.nix"]

        [formatter.clang-format]
        command = "clang-format"
        options = ["-i"]
        includes = ["*.c", "*.h"]
      '';

      perSystem = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          inherit (pkgs) lib stdenvAdapters;
          llvm = pkgs.llvmPackages;
          tracyPkgs = tracy-flake.packages.${system};

          formattedSources = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./flake.nix
              ./package.nix
              (lib.fileset.maybeMissing ./.clang-format)
              ./src
              (lib.fileset.maybeMissing ./tests)
            ];
          };

          clangBase = stdenvAdapters.overrideCC pkgs.stdenv (
            llvm.clang.override { bintools = llvm.bintools; }
          );

          useLinker =
            {
              name,
              bintools ? null,
            }:
            baseStdenv:
            let
              inherit (baseStdenv.cc.bintools) targetPrefix;
              linkedBintools =
                if bintools == null then
                  baseStdenv.cc.bintools
                else
                  baseStdenv.cc.bintools.override (prev: {
                    extraBuildCommands = (prev.extraBuildCommands or "") + ''

                      ln -sf "${bintools}/bin/${targetPrefix}ld.${name}" "$out/bin/${targetPrefix}ld.${name}"
                      ln -sf "${bintools}/bin/${targetPrefix}ld.${name}" "$out/bin/${targetPrefix}ld"
                      if [[ -e "${bintools}/bin/${targetPrefix}${name}" ]]; then
                        ln -sf "${bintools}/bin/${targetPrefix}${name}" "$out/bin/${targetPrefix}${name}"
                      fi
                    '';
                  });
              cc = baseStdenv.cc.override (prev: {
                bintools = linkedBintools;
                extraBuildCommands = (prev.extraBuildCommands or "") + ''

                  cat >> "$out/nix-support/cc-wrapper-hook" <<'EOF'
                  if [[ "''${dontLink:-0}" != 1 && "''${cc1:-0}" != 1 ]]; then
                    extraBefore=("-fuse-ld=${name}" ''${extraBefore+"''${extraBefore[@]}"})
                  fi
                  EOF
                '';
              });
            in
            stdenvAdapters.overrideCC baseStdenv cc;

          # Static keys keep every variant lazy: `nix build` only forces `gcc`.
          toolchains = {
            gcc = pkgs.gccStdenv;
            gcc-lld = useLinker {
              name = "lld";
              bintools = llvm.bintools;
            } pkgs.gccStdenv;
            gcc-mold = useLinker {
              name = "mold";
              bintools = pkgs.mold;
            } pkgs.gccStdenv;
            gcc-wild = useLinker {
              name = "wild";
              bintools = pkgs.wild;
            } pkgs.gccStdenv;
            clang = useLinker { name = "lld"; } clangBase;
            clang-bfd = useLinker {
              name = "bfd";
              bintools = pkgs.bintools;
            } clangBase;
            clang-mold = useLinker {
              name = "mold";
              bintools = pkgs.mold;
            } clangBase;
            clang-wild = useLinker {
              name = "wild";
              bintools = pkgs.wild;
            } clangBase;
          };

          basePackage = pkgs.callPackage ./package.nix {
            tracy-client = tracyPkgs.tracy-client;
          };

          # Synthetic pkg-config file for s2n-tls in devShells alongside all candidates.
          s2nTlsPc =
            pkgs.runCommandLocal "s2n-tls-pc"
              {
                s2nOut = lib.getLib pkgs.s2n-tls;
                s2nDev = lib.getDev pkgs.s2n-tls;
                s2nVer = pkgs.s2n-tls.version;
              }
              ''
                mkdir -p "$out/lib/pkgconfig"
                cat > "$out/lib/pkgconfig/s2n-tls.pc" <<EOF
                prefix=$s2nOut
                libdir=$s2nOut/lib
                includedir=$s2nDev/include

                Name: s2n-tls
                Description: AWS C99 TLS implementation
                Version: $s2nVer
                Requires: libcrypto
                Libs: -L\''${libdir} -ls2n
                Cflags: -I\''${includedir}
                EOF
              '';

          # All TLS backend candidates evaluated for NFSv4 kTLS on Linux 6.18.
          tlsCandidateInputs = [
            pkgs.s2n-tls
            s2nTlsPc
            pkgs.openssl
            pkgs.gnutls
            pkgs.mbedtls
            pkgs.aws-lc
          ];

          # Userspace tools for verifiable QEMU/KVM Linux 6.18 NFSv4-over-kTLS runs.
          qemuVerifyTools = [
            pkgs.qemu_kvm
            pkgs.nfs-utils
            pkgs.keyutils
            pkgs.busybox
            pkgs.iproute2
            pkgs.cpio
            pkgs.xz
            (lib.getBin pkgs.openssl)
          ];

          toolchainPackages = builtins.mapAttrs (
            name: stdenv:
            if name == "gcc" then
              basePackage
            else
              basePackage.override {
                inherit stdenv;
                projectSrc = basePackage.src;
              }
          ) toolchains;

          backendPackages = {
            kettles-s2n = basePackage;
            kettles-openssl = basePackage.override {
              tlsBackend = "openssl";
              projectSrc = basePackage.src;
            };
            kettles-gnutls = basePackage.override {
              tlsBackend = "gnutls";
              projectSrc = basePackage.src;
            };
            kettles-mbedtls = basePackage.override {
              tlsBackend = "mbedtls";
              projectSrc = basePackage.src;
            };
            kettles-awslc = basePackage.override {
              tlsBackend = "awslc";
              projectSrc = basePackage.src;
            };
          };

          devShells = builtins.mapAttrs (
            name: stdenv:
            let
              isClang = stdenv.cc.isClang or false;
              isGNU = stdenv.cc.isGNU or false;
              inherit (stdenv.cc) targetPrefix;
              mkShell = if name == "gcc" then pkgs.mkShell else pkgs.mkShell.override { inherit stdenv; };
              tracyDev = tracyPkgs.tracy;
            in
            mkShell {
              name = "${name}-dev";
              strictDeps = true;

              packages = [
                pkgs.pkg-config
                pkgs.ccache
                (lib.getBin tracyDev)
                llvm.clang-tools
                (if isClang then llvm.lldb else pkgs.gdb)
              ]
              ++ qemuVerifyTools;
              buildInputs = [ tracyDev ] ++ tlsCandidateInputs;

              hardeningDisable = [ "all" ];

              env = {
                TOOLCHAIN = name;
                NIX_ENFORCE_NO_NATIVE = "0";
                NIX_NO_SELF_RPATH = "1";
              };

              shellHook = lib.optionalString isGNU ''
                export AR="${stdenv.cc.cc}/bin/${targetPrefix}gcc-ar" \
                  NM="${stdenv.cc.cc}/bin/${targetPrefix}gcc-nm" \
                  RANLIB="${stdenv.cc.cc}/bin/${targetPrefix}gcc-ranlib"
              '';
            }
          ) toolchains;

          formatter =
            pkgs.runCommandLocal "treefmt"
              {
                passAsFile = [ "script" ];
                script = ''
                  #!${pkgs.runtimeShell}
                  export PATH="${pkgs.nixfmt-rs}/bin:${llvm.clang-tools}/bin''${PATH:+:$PATH}"
                  exec "${pkgs.treefmt}/bin/treefmt" --config-file "${treefmtToml}" "$@"
                '';
                meta.mainProgram = "treefmt";
              }
              ''
                install -Dm755 "$scriptPath" "$out/bin/treefmt"
              '';

          analysisSources = lib.fileset.toSource {
            root = ./.;
            fileset = lib.fileset.unions [
              ./Makefile
              (lib.fileset.maybeMissing ./.clang-tidy)
              ./src
              (lib.fileset.maybeMissing ./tests)
            ];
          };
        in
        {
          packages =
            toolchainPackages
            // backendPackages
            // {
              default = basePackage;
            };
          devShells = devShells // {
            default = devShells.gcc;
          };
          inherit formatter;
          checks = {
            tracy = basePackage.tracy;
            gcc-analyzer =
              pkgs.runCommandWith
                {
                  name = "kettles-gcc-analyzer";
                  stdenv = toolchains.gcc;
                  derivationArgs = {
                    strictDeps = true;
                    nativeBuildInputs = [
                      pkgs.pkg-config
                    ];
                    buildInputs = tlsCandidateInputs ++ [ tracyPkgs.tracy-client ];
                    hardeningDisable = [ "all" ];
                    __structuredAttrs = true;
                  };
                }
                ''
                  cp -R --no-preserve=mode ${analysisSources} work
                  cd work
                  export AR="${toolchains.gcc.cc.cc}/bin/${toolchains.gcc.cc.targetPrefix}gcc-ar" \
                    NM="${toolchains.gcc.cc.cc}/bin/${toolchains.gcc.cc.targetPrefix}gcc-nm" \
                    RANLIB="${toolchains.gcc.cc.cc}/bin/${toolchains.gcc.cc.targetPrefix}gcc-ranlib"

                  make -j"$NIX_BUILD_CORES" CACHE=0 TLS_BACKEND=s2n analyze
                  make -j"$NIX_BUILD_CORES" CACHE=0 TLS_BACKEND=s2n TRACY=1 analyze
                  make -j"$NIX_BUILD_CORES" CACHE=0 TLS_BACKEND=s2n LTO=1 analyze
                  for b in openssl gnutls mbedtls awslc; do
                    make -j"$NIX_BUILD_CORES" CACHE=0 TOOLCHAIN=gcc PROFILE=release ANALYZE=1 WERROR=1 \
                      TLS_BACKEND="$b" "build/gcc-''${b}-release-analyze/backends/tls_''${b}.o"
                  done
                  touch "$out"
                '';
            sanitizers-and-tidy =
              pkgs.runCommandWith
                {
                  name = "kettles-sanitizers-and-tidy";
                  stdenv = toolchains.clang;
                  derivationArgs = {
                    strictDeps = true;
                    nativeBuildInputs = [
                      llvm.clang-tools
                      pkgs.pkg-config
                      (lib.getBin pkgs.openssl)
                    ];
                    buildInputs = tlsCandidateInputs;
                    hardeningDisable = [ "all" ];
                    __structuredAttrs = true;
                  };
                }
                ''
                  cp -R --no-preserve=mode ${analysisSources} work
                  cd work
                  for b in s2n openssl gnutls mbedtls awslc; do
                    make -j"$NIX_BUILD_CORES" SANITIZE=address,undefined TLS_BACKEND="$b" check
                  done

                  check_backend_compdb() {
                    local backend="$1"
                    shift
                    local extra=("$@")
                    make TLS_BACKEND="$backend" "''${extra[@]}" compile_commands.json
                    mapfile -t c_files < <(
                      ${pkgs.findutils}/bin/find src tests -maxdepth 1 -type f -name '*.c' | LC_ALL=C sort
                      echo "src/backends/tls_''${backend}.c"
                    )
                    for f in "''${c_files[@]}"; do
                      env -i PATH="${llvm.clang-tools}/bin:${pkgs.coreutils}/bin" HOME="$TMPDIR" \
                        clangd-unwrapped --check="$f"
                    done
                    env -i PATH="${llvm.clang-tools}/bin:${pkgs.coreutils}/bin" HOME="$TMPDIR" \
                      clang-tidy --warnings-as-errors='*' --quiet -p . "''${c_files[@]}"
                  }

                  check_backend_compdb s2n
                  PKG_CONFIG_PATH="${lib.getDev tracyPkgs.tracy-client}/lib/pkgconfig:$PKG_CONFIG_PATH" \
                    check_backend_compdb s2n TRACY=1
                  for b in openssl gnutls mbedtls awslc; do
                    make TLS_BACKEND="$b" compile_commands.json
                    env -i PATH="${llvm.clang-tools}/bin:${pkgs.coreutils}/bin" HOME="$TMPDIR" \
                      clang-tidy --warnings-as-errors='*' --quiet -p . "src/backends/tls_''${b}.c"
                  done
                  touch "$out"
                '';
            formatting =
              pkgs.runCommandLocal "formatting"
                {
                  nativeBuildInputs = [ formatter ];
                  __structuredAttrs = true;
                }
                ''
                  cp -R --no-preserve=mode ${formattedSources} source
                  treefmt --ci --working-dir source
                  touch "$out"
                '';
          };
        }
      );
    in
    {
      packages = builtins.mapAttrs (_: s: s.packages) perSystem;
      devShells = builtins.mapAttrs (_: s: s.devShells) perSystem;
      checks = builtins.mapAttrs (_: s: s.checks) perSystem;
      formatter = builtins.mapAttrs (_: s: s.formatter) perSystem;

      overlays.default = final: prev: {
        kettles = final.callPackage ./package.nix {
          tracy-client = final.tracy.client or (tracy-flake.overlays.default final prev).tracy.client;
        };
      };
    };
}
