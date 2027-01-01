VER ?= $(VERSION)
GOOS := $(shell go env GOOS)
GOARCH := $(shell go env GOARCH)
APP_NAME := channel404-warp-scanner
GO := GO111MODULE=on CGO_ENABLED=0 go
LDFLAGS = -w -s -X "main.VERSION=$(VER)"

OUT_DIR := bin
DIST_DIR := dist
CORE_DIR := core
XRAY_RELEASE_URL := https://github.com/XTLS/Xray-core/releases/latest/download
XRAY_ZIP := temp/xray.zip


.PHONY: build clean

pre-build:
	@mkdir -p $(OUT_DIR) $(DIST_DIR) temp core

build: pre-build
	@set -e; \
	case "$(GOOS)-$(GOARCH)" in \
		linux-amd64) xray_asset="Xray-linux-64.zip" ;; \
		linux-arm64) xray_asset="Xray-linux-arm64-v8a.zip" ;; \
		linux-arm) xray_asset="Xray-linux-arm32-v7a.zip" ;; \
		linux-386) xray_asset="Xray-linux-32.zip" ;; \
		windows-amd64) xray_asset="Xray-windows-64.zip" ;; \
		windows-arm64) xray_asset="Xray-windows-arm64-v8a.zip" ;; \
		windows-386) xray_asset="Xray-windows-32.zip" ;; \
		darwin-amd64) xray_asset="Xray-macos-64.zip" ;; \
		darwin-arm64) xray_asset="Xray-macos-arm64-v8a.zip" ;; \
		*) echo "No Xray-core release asset for $(GOOS)-$(GOARCH)"; exit 1 ;; \
	esac; \
	echo "Downloading Xray-core ($$xray_asset)..."; \
	rm -rf $(CORE_DIR); \
	mkdir -p $(CORE_DIR); \
	curl -fL -o $(XRAY_ZIP) $(XRAY_RELEASE_URL)/$$xray_asset; \
	unzip -o -q $(XRAY_ZIP) -d $(CORE_DIR); \
	rm $(XRAY_ZIP) $(CORE_DIR)/geoip.dat $(CORE_DIR)/geosite.dat $(CORE_DIR)/README.md; \
	if [ "$(GOOS)" = "windows" ]; then ext=".exe"; else ext=""; fi; \
	test -f "$(CORE_DIR)/xray$$ext" || { echo "Xray core missing after download: $(CORE_DIR)/xray$$ext"; exit 1; }; \
	chmod +x "$(CORE_DIR)/xray$$ext" || true; \
	echo "Building for $(GOOS)-$(GOARCH)..."; \
	outdir="$(OUT_DIR)/$(APP_NAME)-$(GOOS)-$(GOARCH)"; \
	rm -rf "$$outdir"; \
	mkdir -p "$$outdir"; \
	GOOS=$(GOOS) GOARCH=$(GOARCH) $(GO) build -trimpath -ldflags '$(LDFLAGS)' -o "$$outdir/$(APP_NAME)$$ext"; \
	cp LICENSE "$$outdir/"; \
	cp -r $(CORE_DIR) "$$outdir/"; \
	test -f "$$outdir/core/xray$$ext" || { echo "Xray core missing in package: $$outdir/core/xray$$ext"; exit 1; }; \
	archive="$(APP_NAME)-$(GOOS)-$(GOARCH)"; \
	if [ "$(GOOS)" = "windows" ]; then (cd "$$outdir" && zip -9vr -q "../../$(DIST_DIR)/$$archive.zip" .); \
	else tar -czf "$(DIST_DIR)/$$archive.tar.gz" -C "$$outdir/" .; fi; \
	rm -f $(CORE_DIR)/xray*

clean:
	@rm -rf $(OUT_DIR) $(DIST_DIR)
	@rm -f $(CORE_DIR)/xray*
	@rm -f $(CORE_DIR)/LICENSE
