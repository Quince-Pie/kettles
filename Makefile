# GNU Make >= 4.4.  Nix dev shells export CC, PKG_CONFIG and TOOLCHAIN;
# every knob below is overridable on the command line or environment.
#
#   make                          debug build           -> build/<toolchain>-debug/$(NAME)
#   make PROFILE=release          optimised build       -> build/<toolchain>-release/$(NAME)
#   make PROFILE=release TRACY=1  Tracy-instrumented    -> build/<toolchain>-release-tracy/$(NAME)
#   make PROFILE=release LTO=1    full LTO + GCC cache  -> build/<toolchain>-<backend>-release-lto/$(NAME)
#   make PROFILE=release LTO=thin Clang ThinLTO + cache -> build/<toolchain>-<backend>-release-lto-thin/$(NAME)
#   make ANALYZE=1                GCC -fanalyzer build  -> build/<toolchain>-<backend>-<profile>-analyze/$(NAME)
#   make PKGS="zlib"              pkg-config deps       -> -isystem + libs
#   make SANITIZE=address,undefined
#   make CACHE=0                  bypass ccache / LTO caches (default: CACHE=auto)
#   make check                    build and run tests/ in parallel
#   make analyze                  run GCC -fanalyzer (-O2 -Werror) across src/ + tests/
#   make compile_commands.json    self-contained clangd database (src/ + tests/)
#   make tidy                     run clang-tidy across src/ and tests/
#   make install prefix=$HOME/.local
#   make uninstall prefix=$HOME/.local

ifeq ($(filter notintermediate,$(.FEATURES)),)
  $(error GNU Make >= 4.4 is required (found $(MAKE_VERSION)))
endif

.DEFAULT_GOAL := all
.RECIPEPREFIX := >
.DELETE_ON_ERROR:
.SUFFIXES:
MAKEFLAGS += --no-builtin-rules --no-builtin-variables

NAME        ?= kettles
TLS_BACKEND ?= s2n
PROFILE     ?= debug
TRACY       ?= 0
LTO         ?= 0
ANALYZE     ?= 0
WERROR      ?= 0
SANITIZE    ?=
CACHE       ?= auto
PKGS        ?=

# Built-in CC/AR have origin `default` (stripped by --no-builtin-variables), and
# stdenvNoCC sets CC="" / AR="". Normalize both so plain `make` falls back cleanly.
ifeq ($(origin CC),default)
  CC := cc
endif
CC          ?= cc
ifeq ($(strip $(CC)),)
  CC := cc
endif
ifeq ($(origin AR),default)
  AR := ar
endif
AR          ?= ar
ifeq ($(strip $(AR)),)
  AR := ar
endif
PKG_CONFIG  ?= pkg-config
CLANG_TIDY  ?= clang-tidy
INSTALL     ?= install
CPPFLAGS    ?=
CFLAGS      ?=
LDFLAGS     ?=
LDLIBS      ?=
DESTDIR     ?=
prefix      ?= /usr/local
exec_prefix ?= $(prefix)
bindir      ?= $(exec_prefix)/bin

cc_prog     := $(firstword $(CC))
cc_extra    := $(wordlist 2,$(words $(CC)),$(CC))
ifneq ($(filter command line,$(origin CC)),)
  ifeq ($(filter command line,$(origin TOOLCHAIN)),)
    TOOLCHAIN := $(notdir $(cc_prog))
  endif
endif
TOOLCHAIN   ?= $(notdir $(cc_prog))

ifeq ($(filter $(TLS_BACKEND),s2n openssl gnutls mbedtls awslc),)
  $(error TLS_BACKEND must be s2n, openssl, gnutls, mbedtls, or awslc, not '$(TLS_BACKEND)')
endif
ifeq ($(filter $(PROFILE),debug release),)
  $(error PROFILE must be debug or release, not '$(PROFILE)')
endif
ifeq ($(filter $(TRACY),0 1),)
  $(error TRACY must be 0 or 1, not '$(TRACY)')
endif
ifeq ($(filter $(LTO),0 1 thin),)
  $(error LTO must be 0, 1, or thin, not '$(LTO)')
endif
ifeq ($(filter $(ANALYZE),0 1),)
  $(error ANALYZE must be 0 or 1, not '$(ANALYZE)')
endif
ifeq ($(filter $(WERROR),0 1),)
  $(error WERROR must be 0 or 1, not '$(WERROR)')
endif
ifeq ($(filter $(CACHE),auto 0 1),)
  $(error CACHE must be auto, 0, or 1, not '$(CACHE)')
endif

# Resolve compiler binary and Nix wrapper metadata in-process (zero subprocesses).
cc_bin    := $(if $(findstring /,$(cc_prog)),$(cc_prog),$(firstword $(wildcard $(addsuffix /$(cc_prog),$(subst :, ,$(PATH))))))
nix_sup   := $(if $(cc_bin),$(abspath $(dir $(cc_bin))../nix-support))
ifeq ($(if $(nix_sup),$(wildcard $(nix_sup)/orig-cc)),)
  cc_real := $(if $(cc_bin),$(realpath $(cc_bin)))
  nix_sup := $(if $(cc_real),$(abspath $(dir $(cc_real))../nix-support))
endif
orig_cc   := $(if $(nix_sup),$(strip $(file < $(nix_sup)/orig-cc)))
orig_libc := $(if $(nix_sup),$(strip $(file < $(nix_sup)/orig-libc-dev)))
cc_hook   := $(if $(nix_sup),$(file < $(nix_sup)/cc-wrapper-hook))
bt_wrap   := $(if $(nix_sup),$(firstword $(file < $(nix_sup)/propagated-build-inputs)))

# Separate output tree per configuration so switching never clobbers another.
comma    := ,
builddir := build/$(TOOLCHAIN)-$(TLS_BACKEND)-$(PROFILE)$(if $(filter 1,$(TRACY)),-tracy)$(if $(filter 1,$(LTO)),-lto)$(if $(filter thin,$(LTO)),-lto-thin)$(if $(filter 1,$(ANALYZE)),-analyze)$(if $(SANITIZE),-$(subst $(comma),-,$(SANITIZE)))

# ---- flags -------------------------------------------------------------------
# Project flags stay in lowercase variables; user CPPFLAGS, CFLAGS, LDFLAGS and
# LDLIBS are appended last so command-line or environment overrides always win.
warnings := -Wall -Wextra -Wpedantic -Wformat=2 -Wformat-signedness -Wshadow \
            -Wconversion -Wsign-conversion -Wdouble-promotion -Wnull-dereference \
            -Wpointer-arith -Wcast-qual -Wcast-align -Wwrite-strings \
            -Wmissing-prototypes -Wmissing-declarations -Wstrict-prototypes \
            -Wold-style-definition -Wredundant-decls -Wnested-externs -Winit-self \
            -Wimplicit-fallthrough -Walloca -Wvla -Wundef \
            -Werror=implicit-function-declaration \
            -Werror=incompatible-pointer-types -Werror=return-type
warnings.gcc := -Wlogical-op -Wduplicated-cond -Wduplicated-branches \
                -Wtrampolines -Wbidi-chars=any,ucn -Wjump-misses-init \
                -Walloc-zero -Wshift-overflow=2 -Wstringop-overflow=4
analyzer.gcc := -fanalyzer

opt.debug   := -O0 -g3
opt.release := -O2 -g

# Flags shared by compile and link (LTO codegen needs optimisation/sanitizer flags
# at link time; keeping -std=c23, -D*, and -W* out of link steps avoids noise).
cppflags      := -D_GNU_SOURCE -Isrc$(if $(filter release,$(PROFILE)), -DNDEBUG)
link_cflags   := $(opt.$(PROFILE)) -fno-omit-frame-pointer
extra_cflags  :=
ldflags       :=
ldlibs        :=
lto_cache_dir :=
active_goals  := $(filter-out clean uninstall,$(or $(value MAKECMDGOALS),all))

# Detect compiler family in-process via Nix orig-cc or compiler name; fall back
# to $(shell ...) only for unrecognized custom compilers outside Nix.
cc_id := $(or $(orig_cc),$(notdir $(cc_prog)),$(TOOLCHAIN))
ifneq ($(active_goals),)
  ifeq ($(or $(findstring clang,$(cc_id)),$(findstring gcc,$(cc_id))),)
    cc_id := $(shell $(CC) --version 2>/dev/null)
  endif
endif
is_clang := $(findstring clang,$(cc_id))
is_gcc   := $(if $(is_clang),,$(or $(findstring gcc,$(cc_id)),$(findstring GCC,$(cc_id))))

backend_pkg.s2n     := s2n-tls
backend_pkg.openssl := openssl
backend_pkg.gnutls  := gnutls
backend_pkg.mbedtls := mbedtls mbedx509 mbedcrypto
backend_pkg.awslc   := aws-lc

all_pkgs := $(strip $(backend_pkg.$(TLS_BACKEND)) $(PKGS) $(if $(filter 1,$(TRACY)),tracy))

ifneq ($(active_goals),)
  ifneq ($(all_pkgs),)
    raw_pkg_cflags := $(shell $(PKG_CONFIG) --cflags $(all_pkgs))
    ifneq ($(.SHELLSTATUS),0)
      $(error pkg-config failed for '$(all_pkgs)' via $(PKG_CONFIG))
    endif
    pkg_libs := $(shell $(PKG_CONFIG) --libs $(all_pkgs))
    ifneq ($(.SHELLSTATUS),0)
      $(error pkg-config failed for '$(all_pkgs)' via $(PKG_CONFIG))
    endif
    # Rewrite -I<dir> to -isystem <dir> across all prefixes so strict C23 warnings
    # and clang-tidy apply to project code rather than third-party headers.
    cppflags += $(patsubst -I%,-isystem %,$(raw_pkg_cflags))
    ldlibs   += $(pkg_libs)
  endif

  ifneq ($(LTO),0)
    user_fuse_ld := $(patsubst -fuse-ld=%,%,$(lastword $(filter -fuse-ld=%,$(value NIX_CFLAGS_COMPILE_BEFORE) $(cc_extra) $(LDFLAGS) $(value NIX_CFLAGS_COMPILE) $(value NIX_CFLAGS_LINK))))
    hook_fuse_ld := $(if $(findstring -fuse-ld=lld,$(cc_hook)),lld,$(if $(findstring -fuse-ld=mold,$(cc_hook)),mold,$(if $(findstring -fuse-ld=wild,$(cc_hook)),wild,$(if $(findstring -fuse-ld=bfd,$(cc_hook)),bfd))))
    nix_bt_ld    := $(if $(findstring llvm-binutils,$(bt_wrap)),lld,$(if $(findstring mold,$(bt_wrap)),mold,$(if $(findstring wild,$(bt_wrap)),wild,$(if $(findstring binutils,$(bt_wrap)),bfd))))
    ld_id        := $(or $(user_fuse_ld),$(hook_fuse_ld),$(nix_bt_ld))
    ifeq ($(ld_id),)
      ld_ver := $(shell $(CC) -Wl,--version 2>/dev/null)
      ld_id  := $(if $(findstring LLD,$(ld_ver)),lld,$(if $(findstring mold,$(ld_ver)),mold,$(if $(findstring Wild,$(ld_ver)),wild,bfd)))
    endif

    ifeq ($(LTO),1)
      ifneq ($(and $(is_gcc),$(filter lld,$(ld_id))),)
        $(error LTO=1 with GCC + ld.lld is unsupported (ld.lld ignores GCC GIMPLE LTO plugins); use gcc, gcc-mold, gcc-wild, or clang)
      endif
      link_cflags += -flto=auto
      ifeq ($(ANALYZE),1)
        ldflags += $(analyzer.gcc)$(if $(filter 1,$(WERROR)), -Werror)
      endif
      ifneq ($(and $(is_gcc),$(filter-out 0,$(CACHE))),)
        lto_cache_dir := $(builddir)/.lto-cache
        ldflags += -flto-partition=cache -flto-incremental=$(lto_cache_dir)
      endif
    endif

    ifeq ($(LTO),thin)
      ifeq ($(is_clang),)
        $(error LTO=thin requires Clang; use LTO=1 for GCC or enter a clang shell)
      endif
      link_cflags += -flto=thin
      ifneq ($(CACHE),0)
        lto_cache_dir := $(builddir)/.thinlto-cache
        ifneq ($(filter lld,$(ld_id)),)
          ldflags += -Wl,--thinlto-cache-dir=$(lto_cache_dir) -Wl,--thinlto-cache-policy=cache_size_bytes=512m
        else
          ldflags += -Wl,-plugin-opt=cache-dir=$(lto_cache_dir) -Wl,-plugin-opt=cache-policy=cache_size_bytes=512m
        endif
      endif
    endif
  endif

  ifeq ($(ANALYZE),1)
    ifeq ($(is_gcc),)
      $(error ANALYZE=1 requires GCC (-fanalyzer); enter a gcc shell or pass CC=gcc)
    endif
  endif
endif

ifneq ($(SANITIZE),)
  link_cflags += -fsanitize=$(SANITIZE) -fno-sanitize-recover=all
endif

# Resolve plugin-aware gcc-ar on GCC when AR is plain binutils `ar`.
ar_cmd := $(AR)
ifneq ($(and $(is_gcc),$(filter %ar,$(AR))),)
  ifeq ($(findstring /,$(AR))$(findstring gcc-ar,$(AR))$(findstring llvm-ar,$(AR)),)
    gcc_ar_name := $(patsubst %ar,%gcc-ar,$(AR))
    ar_cmd := $(or $(if $(orig_cc),$(wildcard $(orig_cc)/bin/$(gcc_ar_name))),$(firstword $(wildcard $(addsuffix /$(gcc_ar_name),$(subst :, ,$(PATH))))),$(AR))
  endif
endif

cppflags      += $(CPPFLAGS)
cflags_base   := -std=c23 $(warnings) $(link_cflags) $(extra_cflags)
cflags        := $(cflags_base) $(if $(is_gcc),$(warnings.gcc)) $(if $(filter 1,$(ANALYZE)),$(analyzer.gcc)) $(if $(filter 1,$(WERROR)),-Werror) $(CFLAGS)
cflags_compdb := $(cflags_base) $(CFLAGS)
ldflags       += $(LDFLAGS)
ldlibs        += $(LDLIBS)

# ---- graph -------------------------------------------------------------------
# Pure-Make recursive discovery: zero parse-time shell processes, supports nested dirs.
rwildcard = $(foreach d,$(wildcard $(1:=/*)),$(call rwildcard,$d,$2) $(filter $(subst *,%,$2),$d))

all_src_c := $(sort $(call rwildcard,src,*.c))
srcs      := $(filter-out src/backends/%,$(all_src_c)) src/backends/tls_$(TLS_BACKEND).c
objs      := $(srcs:src/%.c=$(builddir)/%.o)
bin       := $(builddir)/$(NAME)

test_srcs := $(sort $(call rwildcard,tests,*.c))
test_objs := $(test_srcs:tests/%.c=$(builddir)/tests/%.o)
test_bins := $(test_srcs:tests/%.c=$(builddir)/tests/%)
test_runs := $(test_bins:%=run-%)
main_obj  := $(filter $(builddir)/main.o,$(objs))
lib_objs  := $(filter-out $(builddir)/main.o,$(objs))
lib_a     := $(if $(lib_objs),$(builddir)/lib$(NAME).a)
depfiles  := $(objs:.o=.d) $(test_objs:.o=.d)

compile_config := $(builddir)/compile.config
link_config    := $(builddir)/link.config
build_rules    := $(MAKEFILE_LIST)

sh_quote = '$(subst ','"'"',$(1))'

# Execute compilation through ccache when enabled and writable:
# - CCACHE_DEPEND=1 uses compiler .d files so C23 `#embed` edits invalidate properly
#   and cache misses skip a separate `cc -E` preprocessor pass.
# - CCACHE_COMPILERCHECK hashes `/nix/store` wrapper path + Nix flag env vars so
#   `mtime=1` store wrappers and `buildInputs` updates never produce stale hits.
define compile_c
@mkdir -p "$(@D)"
@set -eu; obj="$@.tmp.$$$$"; dep="$(@:.o=.d).tmp.$$$$"; \
  trap 'rm -f "$$obj" "$$dep"' 0; trap 'exit 1' HUP INT TERM; \
  printf '%s\n' $(call sh_quote,$(strip $(CC) $(cppflags) $(cflags)) -c -o $@ $<); \
  cc_resolved=$(call sh_quote,$(or $(cc_bin),$(cc_prog))); \
  use_cache=0; \
  if [ "$(CACHE)" = "1" ]; then \
    command -v ccache >/dev/null 2>&1 || { echo "CACHE=1 requires ccache in PATH" >&2; exit 1; }; \
    use_cache=1; \
  elif [ "$(CACHE)" = "auto" ] && [ -z "$${NIX_BUILD_TOP-}" ] && command -v ccache >/dev/null 2>&1; then \
    cdir="$${CCACHE_DIR:-$${XDG_CACHE_HOME:-$${HOME:-}/.cache}/ccache}"; \
    if [ -n "$$cdir" ] && [ "$$cdir" != "/.cache/ccache" ] && mkdir -p "$$cdir" 2>/dev/null && [ -w "$$cdir" ]; then \
      use_cache=1; \
    fi; \
  fi; \
  if [ "$$use_cache" = "1" ]; then \
    case "$$cc_resolved" in \
      /nix/store/*) ccheck="string:$$cc_resolved|$${NIX_CFLAGS_COMPILE-}|$${NIX_CFLAGS_COMPILE_BEFORE-}|$${NIX_HARDENING_ENABLE-}|$${NIX_ENFORCE_NO_NATIVE-}" ;; \
      *) ccheck="$${CCACHE_COMPILERCHECK:-mtime}" ;; \
    esac; \
    CCACHE_DEPEND=1 CCACHE_INODECACHE=1 CCACHE_BASEDIR=$(call sh_quote,$(CURDIR)) \
      CCACHE_SLOPPINESS=time_macros CCACHE_COMPILERCHECK="$$ccheck" \
      ccache $(CC) $(cppflags) $(cflags) -MMD -MP -MF "$$dep" -MQ "$@" -c "$<" -o "$$obj"; \
  else \
    $(CC) $(cppflags) $(cflags) -MMD -MP -MF "$$dep" -MQ "$@" -c "$<" -o "$$obj"; \
  fi; \
  mv -f "$$dep" "$(@:.o=.d)"; \
  touch "$$obj"; \
  mv -f "$$obj" "$@"
endef

define archive_a
@mkdir -p "$(@D)"
@set -eu; tmp="$@.tmp.$$$$"; \
  trap 'rm -f "$$tmp"' 0; trap 'exit 1' HUP INT TERM; \
  printf '%s\n' $(call sh_quote,$(strip $(ar_cmd) rcsD $@ $(1))); \
  rm -f "$$tmp"; \
  $(ar_cmd) rcsD "$$tmp" $(1); \
  mv -f "$$tmp" "$@"
endef

define link_bin
@mkdir -p "$(@D)" $(if $(lto_cache_dir),"$(lto_cache_dir)")
@set -eu; tmp="$@.tmp.$$$$"; \
  trap 'rm -f "$$tmp"' 0; trap 'exit 1' HUP INT TERM; \
  printf '%s\n' $(call sh_quote,$(strip $(CC) $(link_cflags) $(ldflags) -o $@ $(1) $(ldlibs))); \
  $(CC) $(link_cflags) $(ldflags) -o "$$tmp" $(1) $(ldlibs); \
  mv -f "$$tmp" "$@"
endef

.PHONY: all check analyze compdb tidy install uninstall clean FORCE $(test_runs)
all: $(bin)
compdb: compile_commands.json
FORCE:

# Compare-and-replace records: unchanged flags preserve mtime so incremental
# builds do zero work; link-only changes or removed sources only relink.
$(compile_config): FORCE
> @mkdir -p "$(@D)"
> @set -eu; tmp="$@.tmp.$$$$"; \
  trap 'rm -f "$$tmp"' 0; trap 'exit 1' HUP INT TERM; \
  printf '%s\n' \
    $(call sh_quote,$(TOOLCHAIN)) $(call sh_quote,$(CC)) $(call sh_quote,$(or $(cc_bin),$(cc_prog))) \
    $(call sh_quote,$(cppflags)) $(call sh_quote,$(cflags)) \
    "$${NIX_CFLAGS_COMPILE-}" "$${NIX_CFLAGS_COMPILE_BEFORE-}" "$${NIX_HARDENING_ENABLE-}" "$${NIX_ENFORCE_NO_NATIVE-}" > "$$tmp"; \
  if ! cmp -s "$$tmp" "$@" 2>/dev/null; then mv -f "$$tmp" "$@"; fi

$(link_config): FORCE
> @mkdir -p "$(@D)"
> @set -eu; tmp="$@.tmp.$$$$"; \
  trap 'rm -f "$$tmp"' 0; trap 'exit 1' HUP INT TERM; \
  printf '%s\n' \
    $(call sh_quote,$(TOOLCHAIN)) $(call sh_quote,$(CC)) $(call sh_quote,$(or $(cc_bin),$(cc_prog))) \
    $(call sh_quote,$(ar_cmd)) $(call sh_quote,$(link_cflags)) $(call sh_quote,$(ldflags)) \
    $(call sh_quote,$(ldlibs)) $(call sh_quote,$(objs)) \
    "$${NIX_CFLAGS_COMPILE_BEFORE-}" "$${NIX_CFLAGS_COMPILE-}" \
    "$${NIX_CFLAGS_LINK-}" "$${NIX_LDFLAGS-}" "$${NIX_HARDENING_ENABLE-}" > "$$tmp"; \
  if ! cmp -s "$$tmp" "$@" 2>/dev/null; then mv -f "$$tmp" "$@"; fi

$(objs) $(test_objs): $(compile_config) $(build_rules)
$(lib_a) $(bin) $(test_bins): $(link_config) $(build_rules)

ifneq ($(lib_a),)
$(lib_a): $(lib_objs)
> $(call archive_a,$(lib_objs))
endif

ifneq ($(main_obj),)
$(bin): $(main_obj) $(lib_a)
> $(call link_bin,"$(main_obj)" $(lib_a))
else
$(bin): $(objs) $(lib_a)
> $(call link_bin,$(objs))
endif

$(objs): $(builddir)/%.o: src/%.c $(builddir)/%.d
> $(compile_c)

ifneq ($(test_srcs),)
$(test_objs): $(builddir)/tests/%.o: tests/%.c $(builddir)/tests/%.d
> $(compile_c)

$(test_bins): $(builddir)/tests/%: $(builddir)/tests/%.o $(lib_a)
> $(call link_bin,"$<" $(lib_a))
endif

check: $(bin) $(test_runs)
$(test_runs): run-%: %
> @printf 'run %s\n' "$<"; \
  ASAN_OPTIONS="$${ASAN_OPTIONS:-detect_leaks=1:abort_on_error=1:check_initialization_order=1:strict_init_order=1}" \
  UBSAN_OPTIONS="$${UBSAN_OPTIONS:-print_stacktrace=1:halt_on_error=1:report_error_type=1}" \
  "$<"

# Emits a spec-compliant `arguments` array with shell-tokenized flags and hermetic
# `-nostdlibinc -idirafter` Nix libc headers so clangd/clang-tidy work in external
# desktop IDEs on any Linux distro without `/usr/include` pollution or GCC-only flags.
compile_commands.json: FORCE
> @set -eu; tmp="$@.tmp.$$$$"; \
  trap 'rm -f "$$tmp"' 0; trap 'exit 1' HUP INT TERM; \
  set -f; \
  set -- $(call sh_quote,$(or $(cc_bin),$(cc_prog))) $(cc_extra) $(cppflags) $(cflags_compdb) $${NIX_CFLAGS_COMPILE_BEFORE-} $${NIX_CFLAGS_COMPILE-}$(if $(orig_libc), -nostdlibinc -idirafter $(call sh_quote,$(orig_libc)/include)); \
  set +f; \
  CC_DIR=$(call sh_quote,$(CURDIR)) \
  CC_BDIR=$(call sh_quote,$(builddir)) \
  awk -- 'function esc(s,   i, c, out) { \
    out = ""; \
    for (i = 1; i <= length(s); i++) { \
      c = substr(s, i, 1); \
      if (c == "\\") out = out "\\\\"; \
      else if (c == "\"") out = out "\\\""; \
      else if (c == "\t") out = out "\\t"; \
      else if (c == "\r") out = out "\\r"; \
      else if (c == "\n") out = out "\\n"; \
      else out = out c; \
    } \
    return out; \
  } \
  BEGIN { \
    dir = esc(ENVIRON["CC_DIR"]); \
    bdir = ENVIRON["CC_BDIR"]; \
    arg_prefix = ""; \
    for (i = 1; i < ARGC; i++) { \
      if (ARGV[i] == "--COMPDB-FILES--") { i++; break } \
      arg_prefix = arg_prefix (arg_prefix == "" ? "" : ",") "\"" esc(ARGV[i]) "\""; \
    } \
    printf "[\n"; \
    first = 1; \
    for (; i < ARGC; i++) { \
      f = ARGV[i]; \
      o = f; \
      if (substr(o, 1, 4) == "src/") o = substr(o, 5); \
      sub(/\.c$$/, ".o", o); \
      o = bdir "/" o; \
      ef = esc(f); eo = esc(o); \
      if (!first) printf ",\n"; \
      first = 0; \
      printf "  {\"directory\":\"%s\",\"file\":\"%s\",\"output\":\"%s\",\"arguments\":[%s,\"-c\",\"-o\",\"%s\",\"%s\"]}", \
        dir, ef, eo, arg_prefix, eo, ef; \
    } \
    printf "\n]\n"; \
    exit 0; \
  }' "$$@" --COMPDB-FILES-- $(srcs) $(test_srcs) > "$$tmp"; \
  if ! cmp -s "$$tmp" "$@" 2>/dev/null; then mv -f "$$tmp" "$@"; fi

ifeq ($(ANALYZE),1)
analyze: $(bin) $(test_bins)
else
analyze:
> +@$(MAKE) --no-print-directory ANALYZE=1 \
    WERROR=$(if $(filter command line environment,$(origin WERROR)),$(WERROR),1) \
    PROFILE=$(if $(filter command line environment,$(origin PROFILE)),$(PROFILE),release) \
    analyze
endif

tidy: compile_commands.json
> $(CLANG_TIDY) --warnings-as-errors='*' --quiet -p . $(srcs) $(test_srcs)

install: $(bin)
> $(INSTALL) -Dm755 "$(bin)" "$(DESTDIR)$(bindir)/$(NAME)"

uninstall:
> rm -f "$(DESTDIR)$(bindir)/$(NAME)"

clean:
> rm -rf build compile_commands.json

# Missing depfiles trigger object recompilation without a remake/restart loop.
$(depfiles): ;
include $(wildcard $(depfiles))
