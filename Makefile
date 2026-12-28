CC      = clang
CFLAGS  = -O2 -Wall -Wextra -std=c11
SWIFTC  = swiftc
APP     = build/D-Link PLC Utility.app
CLI     = build/dlink-plc

.PHONY: all cli app test clean

all: cli app

cli: src/dlink_plc.c
	@mkdir -p build
	$(CC) $(CFLAGS) -o $(CLI) src/dlink_plc.c

app: cli macos-app/DLinkPLCUtility.swift
	@mkdir -p "$(APP)/Contents/MacOS"
	$(SWIFTC) -O -parse-as-library -module-cache-path build/module-cache \
		-framework SwiftUI -framework AppKit \
		-o "$(APP)/Contents/MacOS/DLinkPLCUtility" macos-app/DLinkPLCUtility.swift
	cp $(CLI) "$(APP)/Contents/MacOS/dlink-plc"
	@printf '%s\n' \
		'<?xml version="1.0" encoding="UTF-8"?>' \
		'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">' \
		'<plist version="1.0"><dict>' \
		'<key>CFBundleExecutable</key><string>DLinkPLCUtility</string>' \
		'<key>CFBundleIdentifier</key><string>local.dlink.plc-utility</string>' \
		'<key>CFBundleName</key><string>D-Link PLC Utility</string>' \
		'<key>CFBundlePackageType</key><string>APPL</string>' \
		'<key>CFBundleShortVersionString</key><string>1.0.0</string>' \
		'<key>LSMinimumSystemVersion</key><string>13.0</string>' \
		'<key>NSHighResolutionCapable</key><true/>' \
		'</dict></plist>' > "$(APP)/Contents/Info.plist"

test: cli
	./$(CLI) selftest

clean:
	rm -rf build
