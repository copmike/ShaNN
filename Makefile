# Builds ShaNN against the system Qt 6: make, then sudo make install.
# See README.md for build dependencies.

PREFIX ?= /usr/local
JOBS ?= $(shell nproc 2>/dev/null || echo 2)
CMAKE_FLAGS ?=

BUILD := $(CURDIR)/build
LIBDIR := $(PREFIX)/lib/shann

# Distributions set GOTOOLCHAIN=local; auto lets an older go download the version core/go.mod asks for.
export GOTOOLCHAIN ?= auto

.PHONY: all check gui core arch-pkg install uninstall clean

all: gui core

check:
	@[ "$$(uname -s)" = Linux ] || { echo "This Makefile builds ShaNN for Linux" >&2; exit 1; }
	@for tool in cmake go protoc; do \
		command -v $$tool >/dev/null || { echo "$$tool not found: install the build dependencies listed in README.md" >&2; exit 1; }; \
	done
	@v=$$(GOTOOLCHAIN=local go env GOVERSION | sed 's/^go//'); \
	[ "$$(printf '%s\n' 1.21 "$$v" | sort -V | head -n1)" = 1.21 ] || { echo "Go $$v is too old: Go 1.21 or newer is needed" >&2; exit 1; }

gui: check
	@gen=""; case " $(CMAKE_FLAGS) " in *" -G "*) ;; *) command -v ninja >/dev/null && gen="-G Ninja" ;; esac; \
	cmake -S . -B "$(BUILD)" $$gen -DCMAKE_BUILD_TYPE=Release -DNKR_PACKAGE=ON \
		-DNKR_DESKTOP_EXEC="$(PREFIX)/bin/shann" \
		-DINPUT_VERSION="$$(sed -n 's/^#### *//p' CHANGELOG.md | head -n1 | tr -d '\r ')" $(CMAKE_FLAGS)
	cmake --build "$(BUILD)" --parallel $(JOBS)

core: check
	@if [ ! -x "$(BUILD)/gobin/protoc-gen-go" ]; then \
		(cd core && GOBIN="$(BUILD)/gobin" go install google.golang.org/protobuf/cmd/protoc-gen-go); \
	fi
	@if [ ! -x "$(BUILD)/gobin/protoc-gen-go-grpc" ]; then \
		(cd core && GOBIN="$(BUILD)/gobin" GOTOOLCHAIN=$$(go env GOVERSION) go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.6.2); \
	fi
	PATH="$(BUILD)/gobin:$$PATH" GOOS=linux GOARCH=$$(go env GOARCH) DEST="$(BUILD)/core" \
		bash script/build_go.sh

arch-pkg:
	bash script/pack_arch.sh

install:
	@[ -x "$(BUILD)/ShaNN" ] && [ -x "$(BUILD)/core/ShaNNCore" ] || { echo "Nothing to install: run make first" >&2; exit 1; }
	install -Dm755 "$(BUILD)/ShaNN" "$(DESTDIR)$(LIBDIR)/ShaNN"
	install -Dm755 "$(BUILD)/core/ShaNNCore" "$(DESTDIR)$(LIBDIR)/ShaNNCore"
	install -d "$(DESTDIR)$(PREFIX)/bin" "$(DESTDIR)$(PREFIX)/share/applications"
	ln -sf "$(LIBDIR)/ShaNN" "$(DESTDIR)$(PREFIX)/bin/shann"
	install -Dm644 res/public/Throne.png "$(DESTDIR)$(PREFIX)/share/icons/hicolor/512x512/apps/shann.png"
	install -Dm644 dist/hyprland/hyprland.lua "$(DESTDIR)$(PREFIX)/share/doc/shann/hyprland.lua"
	install -Dm644 dist/hyprland/hyprland.conf "$(DESTDIR)$(PREFIX)/share/doc/shann/hyprland.conf"
	install -Dm644 LICENSE "$(DESTDIR)$(PREFIX)/share/licenses/shann/LICENSE"
	printf '%s\n' '[Desktop Entry]' 'Type=Application' 'Name=ShaNN' \
		'Comment=Linux Qt 6 GUI proxy client (Throne fork using patterniha/Xray-core)' \
		'Exec=$(PREFIX)/bin/shann %U' 'Icon=shann' 'Terminal=false' 'Categories=Network;' \
		'StartupWMClass=shann' 'MimeType=x-scheme-handler/throne;x-scheme-handler/shann;' \
		>"$(DESTDIR)$(PREFIX)/share/applications/shann.desktop"

uninstall:
	rm -f "$(DESTDIR)$(PREFIX)/bin/shann" "$(DESTDIR)$(PREFIX)/share/applications/shann.desktop" \
		"$(DESTDIR)$(PREFIX)/share/icons/hicolor/512x512/apps/shann.png" \
		"$(DESTDIR)$(PREFIX)/share/doc/shann/hyprland.lua" \
		"$(DESTDIR)$(PREFIX)/share/doc/shann/hyprland.conf" \
		"$(DESTDIR)$(PREFIX)/share/licenses/shann/LICENSE"
	rm -rf "$(DESTDIR)$(LIBDIR)"

clean:
	rm -rf "$(BUILD)"
