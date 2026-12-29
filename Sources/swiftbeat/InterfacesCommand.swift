import SwiftBeatCapture
import ArgumentParser
import SwiftBeatCore

struct Interfaces: ParsableCommand {
    static let configuration = CommandConfiguration(
        abstract: "List capture-capable network interfaces.",
        discussion: "Enumeration needs no privileges; capturing does."
    )

    func run() throws {
        let interfaces = try availableInterfaces()
        guard !interfaces.isEmpty else {
            print("No capture-capable interfaces found.")
            return
        }
        for interface in interfaces {
            print(interface.name)
        }
    }
}
