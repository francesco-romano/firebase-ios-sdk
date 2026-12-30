// Copyright 2023 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

import Foundation

/// The utility class to update the real keychain
final class AuthKeychainStorageReal: AuthKeychainStorage {
  static let shared: AuthKeychainStorageReal = .init()

  private init() {}

  #if os(macOS)
    /// Strips Data Protection Keychain attributes so unprovisioned / ad-hoc macOS builds
    /// can fall back to the local file-based `login.keychain` on `errSecMissingEntitlement`.
    private func legacyQuery(_ query: [String: Any]) -> [String: Any] {
      var stripped = query
      stripped.removeValue(forKey: kSecUseDataProtectionKeychain as String)
      stripped.removeValue(forKey: kSecAttrAccessible as String)
      stripped.removeValue(forKey: kSecAttrAccessGroup as String)
      return stripped
    }

    private func legacyAttributes(_ attributes: [String: Any]) -> [String: Any] {
      var stripped = attributes
      stripped.removeValue(forKey: kSecAttrAccessible as String)
      return stripped
    }
  #endif

  func get(query: [String: Any], result: inout AnyObject?) -> OSStatus {
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    #if os(macOS)
      if status == errSecMissingEntitlement {
        result = nil
        return SecItemCopyMatching(legacyQuery(query) as CFDictionary, &result)
      }
    #endif
    return status
  }

  func add(query: [String: Any]) -> OSStatus {
    let status = SecItemAdd(query as CFDictionary, nil)
    #if os(macOS)
      if status == errSecMissingEntitlement {
        return SecItemAdd(legacyQuery(query) as CFDictionary, nil)
      }
    #endif
    return status
  }

  func update(query: [String: Any], attributes: [String: Any]) -> OSStatus {
    let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    #if os(macOS)
      if status == errSecMissingEntitlement {
        return SecItemUpdate(
          legacyQuery(query) as CFDictionary,
          legacyAttributes(attributes) as CFDictionary
        )
      }
    #endif
    return status
  }

  @discardableResult func delete(query: [String: Any]) -> OSStatus {
    let status = SecItemDelete(query as CFDictionary)
    #if os(macOS)
      if status == errSecMissingEntitlement {
        return SecItemDelete(legacyQuery(query) as CFDictionary)
      }
    #endif
    return status
  }
}
