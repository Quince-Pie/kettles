{
  lib,
  stdenv,
  pkg-config,
  runCommandLocal,
  s2n-tls,
  openssl,
  gnutls,
  mbedtls,
  aws-lc,
  # TLS 1.3 backend: "s2n" (default full RFC 9289), "awslc", "openssl", "gnutls", or "mbedtls".
  tlsBackend ? "s2n",
  # Tracy client library (`out` = libTracyClient.so, `dev` = headers + tracy.pc).
  tracy-client ? null,
  withTracy ? false,
  # Named `projectSrc` rather than `src` because nixpkgs defines a legacy `src`
  # attribute that `callPackage` would inject over this default.
  projectSrc ? lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Makefile
      ./src
      (lib.fileset.maybeMissing ./tests)
    ];
  },
}:
let
  binName = "kettles";
  isGNU = stdenv.cc.isGNU or false;
  inherit (stdenv.cc) targetPrefix;
  gnuBintoolsExports = lib.optionalString isGNU ''
    export AR="${stdenv.cc.cc}/bin/${targetPrefix}gcc-ar" \
      NM="${stdenv.cc.cc}/bin/${targetPrefix}gcc-nm" \
      RANLIB="${stdenv.cc.cc}/bin/${targetPrefix}gcc-ranlib"
  '';

  s2nTlsPc =
    runCommandLocal "s2n-tls-pc"
      {
        s2nOut = lib.getLib s2n-tls;
        s2nDev = lib.getDev s2n-tls;
        s2nVer = s2n-tls.version;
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

  backendDeps = {
    s2n = [
      s2n-tls
      s2nTlsPc
      openssl
    ];
    openssl = [ openssl ];
    gnutls = [ gnutls ];
    mbedtls = [ mbedtls ];
    awslc = [ aws-lc ];
  };

  backendDevDeps = {
    s2n = [
      (lib.getDev s2n-tls)
      (lib.getDev openssl)
    ];
    openssl = [ (lib.getDev openssl) ];
    gnutls = [ (lib.getDev gnutls) ];
    mbedtls = [ ];
    awslc = [ (lib.getDev aws-lc) ];
  };

  selectedDeps =
    backendDeps.${tlsBackend}
      or (throw "kettles: unknown tlsBackend '${tlsBackend}' (expected s2n, openssl, gnutls, mbedtls, or awslc)");
  selectedDevDeps = backendDevDeps.${tlsBackend};
  basePname = if tlsBackend == "s2n" then binName else "${binName}-${tlsBackend}";
in
assert lib.assertMsg (withTracy -> tracy-client != null) "withTracy = true requires tracy-client";
stdenv.mkDerivation (finalAttrs: {
  pname = if withTracy then "${basePname}-tracy" else basePname;
  version = "0.1.0";
  src = projectSrc;

  __structuredAttrs = true;
  strictDeps = true;

  nativeBuildInputs = [ pkg-config ];
  nativeCheckInputs = [ (lib.getBin openssl) ];
  buildInputs = selectedDeps ++ (if withTracy then [ tracy-client ] else [ ]);

  hardeningEnable = [
    "trivialautovarinit"
    "strictflexarrays3"
  ];

  env = {
    NIX_SET_BUILD_ID = "1";
  };

  preBuild = gnuBintoolsExports;
  preFixup = gnuBintoolsExports;

  makeFlags = [
    "NAME=${binName}"
    "TLS_BACKEND=${tlsBackend}"
    "PROFILE=release"
    # stdenv sets shell variable `prefix`; Make needs an explicit assignment.
    "prefix=${placeholder "out"}"
  ]
  ++ (if withTracy then [ "TRACY=1" ] else [ ]);
  enableParallelBuilding = true;

  doCheck = true;
  checkTarget = "check";

  outputChecks.out.disallowedRequisites = [
    stdenv.cc
    stdenv.cc.cc
    stdenv.cc.bintools
    (lib.getDev stdenv.cc.libc)
  ]
  ++ selectedDevDeps
  ++ (if withTracy then [ (lib.getDev tracy-client) ] else [ ]);

  passthru = {
    inherit tlsBackend;
    ${if !withTracy then "tracy" else null} =
      assert lib.assertMsg (tracy-client != null) "passthru.tracy requires tracy-client";
      finalAttrs.finalPackage.overrideAttrs (old: {
        pname = "${old.pname}-tracy";
        buildInputs = (old.buildInputs or [ ]) ++ [ tracy-client ];
        makeFlags = (old.makeFlags or [ ]) ++ [ "TRACY=1" ];
        outputChecks = (old.outputChecks or { }) // {
          out = (old.outputChecks.out or { }) // {
            disallowedRequisites = (old.outputChecks.out.disallowedRequisites or [ ]) ++ [
              (lib.getDev tracy-client)
            ];
          };
        };
        passthru = removeAttrs (old.passthru or { }) [ "tracy" ];
      });
  };

  meta = {
    description = "C23 Linux 6.18 raw io_uring kTLS handshake engine for NFSv4 (RFC 9289)";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
    mainProgram = binName;
  };
})
