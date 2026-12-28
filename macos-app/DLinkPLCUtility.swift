import SwiftUI
import Foundation

// MARK: - Models

struct NetIface: Identifiable, Decodable, Hashable {
    var id: String { name }
    let name: String
    let mac: String
    let up: Bool
    let running: Bool
    let ipv4: String
}

struct PLCDevice: Identifiable, Decodable, Hashable {
    var id: String { "\(mac)-\(interface)" }
    let mac: String
    let interface: String
    let mmv: Int
    let hfid: String
    let fw_version: String
    let fw_date: String
    let host_iface: String

    var displayName: String {
        hfid.isEmpty ? "PowerLine Adapter (\(mac))" : hfid
    }
}

// MARK: - CLI Runner (prefers direct BPF access; falls back to macOS admin prompt if needed)

enum RunnerError: LocalizedError {
    case binaryMissing
    case failed(String)

    var errorDescription: String? {
        switch self {
        case .binaryMissing: return "Bundled dlink-plc helper binary was not found."
        case .failed(let msg): return msg
        }
    }
}

final class PLCRunner {
    static let shared = PLCRunner()

    var helperPath: String? {
        if let url = Bundle.main.executableURL {
            let sibling = url.deletingLastPathComponent().appendingPathComponent("dlink-plc")
            if FileManager.default.isExecutableFile(atPath: sibling.path) {
                return sibling.path
            }
        }
        let fallback = FileManager.default.currentDirectoryPath + "/dlink-plc"
        return FileManager.default.isExecutableFile(atPath: fallback) ? fallback : nil
    }

    func run(args: [String], needsBPF: Bool) async throws -> String {
        guard let bin = helperPath else { throw RunnerError.binaryMissing }
        return try await Task.detached(priority: .userInitiated) {
            if !needsBPF || FileManager.default.isWritableFile(atPath: "/dev/bpf0") {
                return try self.execDirect(bin: bin, args: args)
            }
            return try self.execElevated(bin: bin, args: args)
        }.value
    }

    private func execDirect(bin: String, args: [String]) throws -> String {
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: bin)
        proc.arguments = args
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        try proc.run()
        proc.waitUntilExit()
        let outData = outPipe.fileHandleForReading.readDataToEndOfFile()
        let errData = errPipe.fileHandleForReading.readDataToEndOfFile()
        let outStr = String(data: outData, encoding: .utf8) ?? ""
        let errStr = String(data: errData, encoding: .utf8) ?? ""
        if proc.terminationStatus != 0 {
            throw RunnerError.failed(errStr.isEmpty ? outStr : errStr)
        }
        return outStr
    }

    private func shellQuote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    private func execElevated(bin: String, args: [String]) throws -> String {
        let cmd = ([bin] + args).map(shellQuote).joined(separator: " ")
        let escaped = cmd
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        let script = "do shell script \"\(escaped)\" with administrator privileges"
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        proc.arguments = ["-e", script]
        let outPipe = Pipe()
        let errPipe = Pipe()
        proc.standardOutput = outPipe
        proc.standardError = errPipe
        try proc.run()
        proc.waitUntilExit()
        let outStr = String(data: outPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        let errStr = String(data: errPipe.fileHandleForReading.readDataToEndOfFile(), encoding: .utf8) ?? ""
        if proc.terminationStatus != 0 {
            throw RunnerError.failed(errStr.isEmpty ? "Operation cancelled or failed." : errStr)
        }
        return outStr
    }
}

// MARK: - ViewModel

@MainActor
final class PLCViewModel: ObservableObject {
    @Published var interfaces: [NetIface] = []
    @Published var selectedIface: String = ""
    @Published var devices: [PLCDevice] = []
    @Published var selectedDevice: PLCDevice?
    @Published var isBusy = false
    @Published var statusMessage = "Select an Ethernet interface and click Scan."
    @Published var detailTitle = ""
    @Published var detailText = ""
    @Published var showDetail = false
    @Published var showKeySheet = false
    @Published var showResetAlert = false
    @Published var newPassword = ""
    @Published var keySecure = true
    @Published var errorMessage: String?

    func loadInterfaces() async {
        do {
            let out = try await PLCRunner.shared.run(args: ["list-ifaces", "--json"], needsBPF: false)
            let data = Data(out.utf8)
            let list = try JSONDecoder().decode([NetIface].self, from: data)
            interfaces = list
            if selectedIface.isEmpty {
                selectedIface = list.first(where: { $0.up && $0.running && !$0.ipv4.isEmpty })?.name
                    ?? list.first(where: { $0.up && $0.running })?.name
                    ?? list.first?.name
                    ?? ""
            }
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func scan() async {
        guard !selectedIface.isEmpty else {
            errorMessage = "No Ethernet interface selected."
            return
        }
        isBusy = true
        statusMessage = "Scanning on \(selectedIface)..."
        defer { isBusy = false }
        do {
            let out = try await PLCRunner.shared.run(
                args: ["scan", "-i", selectedIface, "-t", "2", "--json"],
                needsBPF: true
            )
            let list = try JSONDecoder().decode([PLCDevice].self, from: Data(out.utf8))
            devices = list
            selectedDevice = list.first
            statusMessage = list.isEmpty
                ? "No D-Link PowerLine devices found on \(selectedIface)."
                : "Found \(list.count) device(s)."
        } catch {
            statusMessage = "Scan failed."
            errorMessage = error.localizedDescription
        }
    }

    func showInfo() async {
        guard let dev = selectedDevice else { return }
        await runAndDisplay(title: "Device Info — \(dev.mac)",
                            args: ["info", "-i", dev.host_iface, "-m", dev.mac])
    }

    func showNetworkInfo() async {
        guard let dev = selectedDevice else { return }
        await runAndDisplay(title: "Network Info — \(dev.mac)",
                            args: ["nw-info", "-i", dev.host_iface, "-m", dev.mac])
    }

    func showStats() async {
        guard let dev = selectedDevice else { return }
        await runAndDisplay(title: "Link Rates — \(dev.mac)",
                            args: ["stats", "-i", dev.host_iface, "-m", dev.mac])
    }

    func simpleConnect(_ action: String) async {
        guard let dev = selectedDevice else { return }
        await runAndDisplay(title: "Simple Connect (\(action)) — \(dev.mac)",
                            args: ["simple-connect", "-i", dev.host_iface, "-m", dev.mac, action])
    }

    func applyKey() async {
        guard let dev = selectedDevice else { return }
        let pw = newPassword
        guard pw.count >= 8 && pw.count <= 64 else {
            errorMessage = "Network password must be between 8 and 64 characters."
            return
        }
        showKeySheet = false
        newPassword = ""
        let modeFlag = keySecure ? "--secure" : "--simple"
        await runAndDisplay(title: "Change Network Key — \(dev.mac)",
                            args: ["set-key", "-i", dev.host_iface, "-m", dev.mac, pw, modeFlag])
    }

    func restart() async {
        guard let dev = selectedDevice else { return }
        await runAndDisplay(title: "Restart Adapter — \(dev.mac)",
                            args: ["restart", "-i", dev.host_iface, "-m", dev.mac])
    }

    func factoryReset() async {
        guard let dev = selectedDevice else { return }
        await runAndDisplay(title: "Factory Reset — \(dev.mac)",
                            args: ["factory-reset", "-i", dev.host_iface, "-m", dev.mac, "--yes"])
    }

    private func runAndDisplay(title: String, args: [String]) async {
        isBusy = true
        statusMessage = "Running \(args[0])..."
        defer { isBusy = false }
        do {
            let out = try await PLCRunner.shared.run(args: args, needsBPF: true)
            detailTitle = title
            detailText = out.trimmingCharacters(in: .whitespacesAndNewlines)
            showDetail = true
            statusMessage = "\(args[0]) completed."
        } catch {
            statusMessage = "\(args[0]) failed."
            errorMessage = error.localizedDescription
        }
    }
}

// MARK: - Views

struct ContentView: View {
    @StateObject private var vm = PLCViewModel()

    var body: some View {
        NavigationSplitView {
            VStack(spacing: 0) {
                HStack {
                    Picker("Interface", selection: $vm.selectedIface) {
                        ForEach(vm.interfaces) { iface in
                            Text("\(iface.name) (\(iface.ipv4.isEmpty ? iface.mac : iface.ipv4))")
                                .tag(iface.name)
                        }
                    }
                    .labelsHidden()
                    Button {
                        Task { await vm.scan() }
                    } label: {
                        Label("Scan", systemImage: "magnifyingglass")
                    }
                    .disabled(vm.isBusy || vm.selectedIface.isEmpty)
                }
                .padding(10)

                Divider()

                List(vm.devices, selection: $vm.selectedDevice) { dev in
                    VStack(alignment: .leading, spacing: 3) {
                        Text(dev.hfid.isEmpty ? "D-Link PLC Adapter" : dev.hfid)
                            .font(.headline)
                            .lineLimit(1)
                        Text("\(dev.mac)  •  \(dev.interface)  •  HPAV \(dev.mmv).0")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    .tag(dev)
                    .padding(.vertical, 3)
                }
                .overlay {
                    if vm.devices.isEmpty {
                        Text("No devices discovered")
                            .foregroundColor(.secondary)
                    }
                }
            }
            .navigationSplitViewColumnWidth(min: 270, ideal: 310)
        } detail: {
            if let dev = vm.selectedDevice {
                VStack(alignment: .leading, spacing: 18) {
                    VStack(alignment: .leading, spacing: 6) {
                        Text(dev.displayName)
                            .font(.title2).bold()
                        Grid(alignment: .leading, horizontalSpacing: 16, verticalSpacing: 4) {
                            GridRow {
                                Text("MAC Address:").foregroundColor(.secondary)
                                Text(dev.mac).font(.system(.body, design: .monospaced))
                            }
                            GridRow {
                                Text("Interface:").foregroundColor(.secondary)
                                Text("\(dev.interface) via \(dev.host_iface)")
                            }
                            if !dev.fw_version.isEmpty {
                                GridRow {
                                    Text("Firmware:").foregroundColor(.secondary)
                                    Text(dev.fw_version)
                                }
                            }
                            if !dev.fw_date.isEmpty {
                                GridRow {
                                    Text("Firmware Date:").foregroundColor(.secondary)
                                    Text(dev.fw_date)
                                }
                            }
                        }
                    }

                    Divider()

                    LazyVGrid(columns: [GridItem(.flexible()), GridItem(.flexible())], spacing: 12) {
                        actionButton("Show Device Info", systemImage: "info.circle") {
                            Task { await vm.showInfo() }
                        }
                        actionButton("Network Info", systemImage: "network") {
                            Task { await vm.showNetworkInfo() }
                        }
                        actionButton("Link Rates (PHY)", systemImage: "speedometer") {
                            Task { await vm.showStats() }
                        }
                        actionButton("Simple Connect", systemImage: "link.badge.plus") {
                            Task { await vm.simpleConnect("start") }
                        }
                        actionButton("Change Key", systemImage: "key.fill") {
                            vm.showKeySheet = true
                        }
                        actionButton("Restart Adapter", systemImage: "arrow.clockwise") {
                            Task { await vm.restart() }
                        }
                        actionButton("Factory Default", systemImage: "arrow.counterclockwise", role: .destructive) {
                            vm.showResetAlert = true
                        }
                    }

                    HStack(spacing: 8) {
                        Image(systemName: "shield.lefthalf.filled")
                            .foregroundColor(.secondary)
                        Text("Firmware flashing is intentionally disabled to prevent bricking unverified hardware.")
                            .font(.caption)
                            .foregroundColor(.secondary)
                    }
                    .padding(.top, 4)

                    Spacer()

                    HStack {
                        if vm.isBusy {
                            ProgressView().controlSize(.small)
                        }
                        Text(vm.statusMessage)
                            .font(.caption)
                            .foregroundColor(.secondary)
                        Spacer()
                    }
                }
                .padding(24)
            } else {
                VStack(spacing: 12) {
                    Image(systemName: "cable.connector.horizontal")
                        .font(.system(size: 42))
                        .foregroundColor(.secondary)
                    Text("D-Link PLC Utility")
                        .font(.title2).bold()
                    Text("Connect to the same Ethernet network as your DHP-701AV adapter, select the interface, and click Scan.")
                        .foregroundColor(.secondary)
                        .multilineTextAlignment(.center)
                        .frame(maxWidth: 360)
                    Text(vm.statusMessage)
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .padding(.top, 8)
                }
                .padding()
            }
        }
        .frame(minWidth: 720, minHeight: 440)
        .task { await vm.loadInterfaces() }
        .sheet(isPresented: $vm.showDetail) {
            VStack(alignment: .leading, spacing: 12) {
                Text(vm.detailTitle).font(.headline)
                ScrollView {
                    Text(vm.detailText.isEmpty ? "(no output)" : vm.detailText)
                        .font(.system(.body, design: .monospaced))
                        .textSelection(.enabled)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(10)
                .background(Color(NSColor.textBackgroundColor))
                .cornerRadius(6)
                HStack {
                    Spacer()
                    Button("OK") { vm.showDetail = false }
                        .keyboardShortcut(.defaultAction)
                }
            }
            .padding(20)
            .frame(minWidth: 520, minHeight: 320)
        }
        .sheet(isPresented: $vm.showKeySheet) {
            VStack(alignment: .leading, spacing: 14) {
                Text("Change Network Key").font(.headline)
                Text("Enter a network password (8–64 characters). HomePlug AV derives a 128-bit NMK using PBKDF1-SHA256.")
                    .font(.caption)
                    .foregroundColor(.secondary)
                SecureField("New network password", text: $vm.newPassword)
                    .textFieldStyle(.roundedBorder)
                Toggle("Use SECURE level (recommended)", isOn: $vm.keySecure)
                HStack {
                    Spacer()
                    Button("Cancel") { vm.showKeySheet = false; vm.newPassword = "" }
                    Button("Apply") { Task { await vm.applyKey() } }
                        .keyboardShortcut(.defaultAction)
                        .disabled(vm.newPassword.count < 8 || vm.newPassword.count > 64)
                }
            }
            .padding(20)
            .frame(width: 400)
        }
        .alert("Factory Default Reset", isPresented: $vm.showResetAlert) {
            Button("Cancel", role: .cancel) {}
            Button("Reset Adapter", role: .destructive) {
                Task { await vm.factoryReset() }
            }
        } message: {
            Text("This will reset \(vm.selectedDevice?.mac ?? "the adapter") back to factory defaults and disconnect it from your current PowerLine network.")
        }
        .alert("Error", isPresented: Binding(
            get: { vm.errorMessage != nil },
            set: { if !$0 { vm.errorMessage = nil } }
        )) {
            Button("OK") { vm.errorMessage = nil }
        } message: {
            Text(vm.errorMessage ?? "")
        }
    }

    private func actionButton(_ title: String, systemImage: String, role: ButtonRole? = nil, action: @escaping () -> Void) -> some View {
        Button(role: role, action: action) {
            HStack {
                Image(systemName: systemImage)
                Text(title)
                Spacer()
            }
            .padding(.vertical, 6)
            .padding(.horizontal, 4)
        }
        .buttonStyle(.bordered)
        .disabled(vm.isBusy)
    }
}

@main
struct DLinkPLCUtilityApp: App {
    var body: some Scene {
        WindowGroup {
            ContentView()
        }
        .windowResizability(.contentMinSize)
    }
}
