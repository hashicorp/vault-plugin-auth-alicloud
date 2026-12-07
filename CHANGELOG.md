## v0.24.2
### December 4, 2026

* VAULT-52853: chore: automated Go/dependency update via vault-plugin-release (#169)
* VAULT-51873: cli: support custom binary names in help (#168)
* Update changelog for v0.24.1 release (#167)

## v0.24.1
### October 22, 2026

* update dependencies to resolve security vulnerabilities (#166)
* [CHANGELOG] Prepare for v0.24.0 release (#164)

## Unreleased

* Update golang.org/x/crypto and its required dependencies to address CRT security scan finding GO-2026-5932.

## v0.24.0
### September 25, 2026

* VAULT-50075: chore: upgrade vault/sdk to v0.26.0 (#163)
* VAULT-50075: chore: automated Go/dependency update via vault-plugin-release (#162)
* Added missing OpenAPI metadata to the API endpoints (#161)
* update dependencies to address secvuln (#160)

## v0.23.1
### March 18, 2028

IMPROVEMENTS:
* Updated dependencies (#157):
  * github.com/hashicorp/vault/sdk v0.23.0 => v0.24.0

## v0.23.0
### March 16, 2026

IMPROVEMENTS:
* Updated dependencies (#156):
   * go 1.25.0 => 1.26.1
   * github.com/hashicorp/vault/sdk v0.19.0 => v0.23.0
   * golang.org/x/text v0.27.0 => v0.31.0
   * golang.org/x/sys v0.34.0 => v0.38.0
   * golang.org/x/crypto v0.40.0 => v0.45.0
   * golang.org/x/net v0.42.0 => v0.47.0
   * github.com/hashicorp/vault/api v1.21.0 => v1.22.0

## v0.22.0
### October 1, 2025

* Automated dependency upgrades (#137)
* [COMPLIANCE] Add Copyright and License Headers (#143)
* Update changelog for v0.21.1 release (#149)
* Bump go to 1.25.1 and update indirect dependencies (#144)
* Add backport assistant workflow (#141)
* init changie (#142)
* Add backport assistant workflow (#140)
* [Compliance] - PR Template Changes Required (#139)

## v0.21.1
### September 25, 2025

* backport of commit 4d476c18578c757cd84cb4723941332360ef6ef3 (#146)

## 0.21.0
### May 28, 2025

IMPROVEMENTS:
* Updated dependencies:
  * golang.org/x/crypto v0.33.0 => v0.38.0
  * golang.org/x/net v0.35.0 => v0.40.0
  * golang.org/x/sys v0.30.0 => v0.33.0
  * golang.org/x/text v0.22.0 => v0.25.0
  * go 1.23.3 => 1.24
  * toolchain go1.23.5 => go1.24.3
  * github.com/go-jose/go-jose/v4 v4.0.4 => v4.1.0
  * github.com/stretchr/testify v1.9.0 => v1.10.0
  * github.com/aliyun/alibaba-cloud-sdk-go v1.63.84 -> v1.63.107
  * github.com/hashicorp/vault/api v1.15.0 -> v1.16.0
  * github.com/hashicorp/vault/sdk v0.14.1 -> v0.15.2

## 0.20.0
### Feb 12, 2025

IMPROVEMENTS:
* Updated dependencies: 
  * (https://github.com/hashicorp/vault-plugin-auth-alicloud/pull/131)
  * (https://github.com/hashicorp/vault-plugin-auth-alicloud/pull/134) 

## 0.19.0
### Sept 3, 2024

IMPROVEMENTS:
* Updated dependencies: (https://github.com/hashicorp/vault-plugin-auth-alicloud/pull/129)

## 0.18.0
### May 20, 2024

IMPROVEMENTS:
* Updated dependencies: (https://github.com/hashicorp/vault-plugin-auth-alicloud/pull/122)
* bump github.com/hashicorp/go-plugin v1.5.2 to => v1.6.0 to enable running the plugin in containers

## 0.17.0
### Feb 2, 2024

IMPROVEMENTS:
* Updated dependencies:
  * github.com/aliyun/alibaba-cloud-sdk-go v1.62.665 => v1.62.676
  * github.com/hashicorp/vault/api v1.10.0 => v1.11.0
  * github.com/stretchr/testify v1.8.3 => v1.8.4


## 0.16.1
### Jan 23, 2024

IMPROVEMENTS:
* Updated dependencies:
  * github.com/aliyun/alibaba-cloud-sdk-go v1.62.479 -> v1.62.665
  * github.com/hashicorp/go-hclog v1.5.0 -> v1.6.2
  * github.com/hashicorp/go-sockaddr v1.0.2 -> v1.0.6
  * github.com/hashicorp/vault/api v1.9.2 -> v1.10.0
  * github.com/hashicorp/vault/sdk v0.9.2 -> v0.10.2
  * golang.org/x/crypto 0.6.0 -> 0.17.0
  * golang.org/x/net 0.8.0 -> 0.17.0
  * github.com/go-jose/go-jose/v3 3.0.0 -> 3.0.1
  * google.golang.org/grpc 1.57.0 -> 1.57.1
  * github.com/docker/docker 24.0.5+incompatible -> 24.0.7+incompatible


## 0.16.0
### July 27, 2023

IMPROVEMENTS:
* Updated dependencies [GH-87](https://github.com/hashicorp/vault-plugin-auth-alicloud/pull/87):
  * `github.com/aliyun/alibaba-cloud-sdk-go` v1.62.301 -> v1.62.479
  * `github.com/hashicorp/vault/api` v1.9.1 -> v1.9.2
  * `github.com/hashicorp/vault/sdk` v0.9.0 -> v0.9.2

## 0.15.0
### May 24, 2023

IMPROVEMENTS:
* enable plugin multiplexing [GH-61](https://github.com/hashicorp/vault-plugin-auth-alicloud/pull/61)
* update dependencies
  * `github.com/hashicorp/vault/api` v1.9.1
  * `github.com/hashicorp/vault/sdk` v0.9.0
  * `github.com/aliyun/alibaba-cloud-sdk-go` v1.62.301

## 0.14.0
### February 6, 2023

Change:
* Require the `role` field on login

Bug Fixes:
* fix regression in vault login command that caused login to fail

Improvements:
* Update dependencies [GH-43](https://github.com/hashicorp/vault-plugin-auth-alicloud/pull/43)
  * github.com/aliyun/alibaba-cloud-sdk-go v1.61.1842
  * github.com/hashicorp/go-hclog v1.3.1
  * github.com/hashicorp/go-uuid v1.0.3
  * github.com/hashicorp/vault/api v1.8.2
  * github.com/hashicorp/vault/sdk v0.6.1

## 0.12.0
### May 25, 2022

* dep: update golang/x/sys to 9388b58f7150 [[GH-36](https://github.com/hashicorp/vault-plugin-auth-alicloud/pull/36)]
