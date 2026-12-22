import Foundation

enum AppStrings {
    static var isZh: Bool { UserDefaults.standard.string(forKey: "clipbridge_lang") == "zh" }
    static func t(_ en: String, _ zh: String) -> String { isZh ? zh : en }
}
