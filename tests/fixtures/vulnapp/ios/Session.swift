// Intentionally vulnerable sample for taintwise tests. Do not deploy.
import Foundation

func saveSession(token: String) {
    UserDefaults.standard.set(token, forKey: "authToken")
}
