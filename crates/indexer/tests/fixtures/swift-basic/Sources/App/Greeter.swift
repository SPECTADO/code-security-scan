import Foundation

struct Greeter {
    func greet(name: String) -> String {
        return prefix() + name
    }

    private func prefix() -> String {
        return "Hello, "
    }
}
