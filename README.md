# SafeVault

Security-focused **ASP.NET Core 8 Web API** (C# + SQLite) demonstrating practical defenses against common web vulnerabilities: **SQL injection, XSS, weak password storage, brute-force logins, and broken access control**, backed by an automated security test suite.

[![.NET](https://img.shields.io/badge/.NET-8.0-512BD4?logo=dotnet&logoColor=white)](SafeVault.csproj)
[![SQLite](https://img.shields.io/badge/SQLite-Parameterized%20SQL-003B57?logo=sqlite&logoColor=white)](Data/UserRepository.cs)
[![JWT](https://img.shields.io/badge/Auth-JWT%20%2B%20BCrypt-black?logo=jsonwebtokens&logoColor=white)](Services/AuthenticationService.cs)
[![xUnit](https://img.shields.io/badge/Tests-Security%20Suite-2EAD33?logo=dotnet&logoColor=white)](Tests/)

---

## Overview

SafeVault is a user-account API engineered around defense-in-depth principles. Every external input is validated and sanitized, every SQL query is parameterized, passwords are stored using salted **BCrypt** hashes, authentication defends against brute-force and username enumeration, and privileged routes enforce database-backed **role-based access control (RBAC)**.

## Security Controls

| Vulnerability | Mitigation Implemented | Module |
| --- | --- | --- |
| **Cross-Site Scripting (XSS)** | Control-character stripping, HTML encoding via `InputSanitizer.Sanitize`, whitelist validation, and CSP / `X-Content-Type-Options` / `X-Frame-Options` headers | `Services/InputSanitizer.cs` |
| **SQL Injection** | Strictly parameterized SQLite queries and escaped `LIKE` wildcards — zero string concatenation | `Data/UserRepository.cs` |
| **Weak Password Storage** | **BCrypt** hashing with per-user random salt and work factor 11; malformed hashes always fail closed | `Services/PasswordService.cs` |
| **Brute-Force & Enumeration** | Account lockout for 5 minutes after 5 failed attempts; identical error responses and dummy hash verification for unknown usernames | `Data/AuthRepository.cs`, `Services/AuthenticationService.cs` |
| **Broken Access Control** | Server-side RBAC (`User` / `Admin`), `AdminOnly` policy, database-backed role re-verification; self-registration always assigns `User` | `Services/AuthorizationService.cs` |

## API Endpoints

| Method | Path | Access |
| --- | --- | --- |
| `POST` | `/register` | Public (always assigns `User` role) |
| `POST` | `/login` | Public (returns signed JWT; locks after 5 failed attempts) |
| `GET` | `/profile` | Authenticated user |
| `GET` | `/user/area` | `User` or `Admin` |
| `GET` | `/admin/dashboard?search=...` | `Admin` only |

## Tech Stack

| Layer | Technologies |
| --- | --- |
| **Backend** | C#, .NET 8, ASP.NET Core Minimal API |
| **Database** | SQLite (parameterized ADO.NET queries) |
| **Security** | BCrypt.Net, JWT Bearer Authentication, RBAC, Security Headers |
| **Testing** | Automated Unit & HTTP Integration Security Test Suite |

## Project Structure

```text
SafeVault/
├── Data/
│   ├── AuthRepository.cs         # Failed login tracking & lockout persistence
│   └── UserRepository.cs         # Parameterized SQLite user queries
├── Models/
│   ├── LoginRequest.cs
│   └── User.cs
├── Services/
│   ├── AuthenticationService.cs  # Constant-time style login & JWT issuance
│   ├── AuthorizationService.cs   # Database-backed RBAC checks
│   ├── InputSanitizer.cs         # Whitelist validation & XSS encoding
│   └── PasswordService.cs        # BCrypt hashing & verification
├── Tests/
│   ├── ApiIntegrationTests.cs    # 401/403/200, tampered JWT, XSS encoding
│   ├── AuthenticationTests.cs    # Valid/invalid login, BCrypt, lockout, default role
│   ├── AuthorizationTests.cs     # RBAC enforcement & role case validation
│   ├── InputValidationTests.cs   # Whitelist rules & XSS payload neutralization
│   └── SqlInjectionTests.cs      # SQLi payloads against queries & table integrity
├── Program.cs
└── appsettings.json
```

## Quick Start

Requires [.NET 8 SDK](https://dotnet.microsoft.com/download).

```powershell
# Run the full security test suite
dotnet test SafeVault.sln

# Run the API locally (seeds an initial "admin" account)
$env:Seed__AdminPassword = "ChangeMe123!"
$env:Jwt__Key = "replace-with-a-long-random-secret-at-least-32-chars"
dotnet run --project SafeVault.csproj
```

On Bash / macOS / Linux:

```bash
export Seed__AdminPassword="ChangeMe123!"
export Jwt__Key="replace-with-a-long-random-secret-at-least-32-chars"
dotnet run --project SafeVault.csproj
```

## Automated Security Tests

**87/87 tests passing** (`dotnet test SafeVault.sln`):

| Test File | Coverage |
| --- | --- |
| `InputValidationTests` | Whitelist rules; neutralizes `<script>`, `<img onerror>`, `<svg onload>` payloads |
| `SqlInjectionTests` | Defends against `' OR 1=1 --` and `'; DROP TABLE Users; --` payloads |
| `AuthenticationTests` | Valid/invalid logins, BCrypt storage, 5-attempt lockout, default `User` role |
| `AuthorizationTests` | `Admin` access vs `User` denial, unknown and wrong-cased roles rejected |
| `ApiIntegrationTests` | Real HTTP pipeline: `401` unauthenticated, `403` non-admin, `200` admin, tampered JWT rejection, encoded XSS output |

## Author

**Aleh Kapusta** — Full-Stack Developer (.NET / TypeScript / React / Angular)  
[GitHub](https://github.com/Dj-Rom) · [LinkedIn](https://pl.linkedin.com/in/aleh-kapusta) · [Telegram](https://t.me/DjRomPoland)
