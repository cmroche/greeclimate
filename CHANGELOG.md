# [4.5.0](https://github.com/cmroche/greeclimate/compare/v4.4.0...v4.5.0) (2026-12-31)

### Bug Fixes

* **device:** select CS532Z buzzer properties by minimum firmware version ([#317](https://github.com/cmroche/greeclimate/issues/317)) ([5e8fbcd](https://github.com/cmroche/greeclimate/commit/5e8fbcdc0d7473f25dec5945c9558d80e5066a8d))
* **device:** send standalone AC buzzer updates ([#314](https://github.com/cmroche/greeclimate/issues/314)) ([83e84a1](https://github.com/cmroche/greeclimate/commit/83e84a1e3f9f8751300640050c7accfcd0c1ef55))

# [4.4.0](https://github.com/cmroche/greeclimate/compare/v4.3.7...v4.4.0) (2026-12-28)

### Bug Fixes

* select AC buzzer commands by reported firmware version ([#309](https://github.com/cmroche/greeclimate/issues/309)) ([f7c7a92](https://github.com/cmroche/greeclimate/commit/f7c7a92fec857e9b3f52421d4cc8bf486c7c0a92))

### Features

* support half-degree Celsius targets on MID 10015 air conditioners ([#311](https://github.com/cmroche/greeclimate/issues/311)) ([92cbdac](https://github.com/cmroche/greeclimate/commit/92cbdacad249c744070b62b19b8f213c8d79d80a))

## [4.3.7](https://github.com/cmroche/greeclimate/compare/v4.3.6...v4.3.7) (2026-12-21)

### Bug Fixes

* **device:** restore status polling for MID 13000 ([#301](https://github.com/cmroche/greeclimate/issues/301)) ([cd069d4](https://github.com/cmroche/greeclimate/commit/cd069d444ee5bd1bd7c244f90ae19d524d6a201e)), closes [#299](https://github.com/cmroche/greeclimate/issues/299)

## [4.3.6](https://github.com/cmroche/greeclimate/compare/v4.3.5...v4.3.6) (2026-12-14)


### Bug Fixes

* **deps:** allow PyCryptodome 4.x ([#296](https://github.com/cmroche/greeclimate/issues/296)) ([e2ed72e](https://github.com/cmroche/greeclimate/commit/e2ed72e4d7b570668cae367c60ba5d54497dec67))
* **device:** restore status polling for MID 10007 ([#297](https://github.com/cmroche/greeclimate/issues/297)) ([065526e](https://github.com/cmroche/greeclimate/commit/065526efdefa4a57b4e28d8bf7489e98c4c0dbec))

## [4.3.5](https://github.com/cmroche/greeclimate/compare/v4.3.4...v4.3.5) (2026-12-04)


### Bug Fixes

* restore status polling for MID 15000 RV air conditioners ([e9a7e92](https://github.com/cmroche/greeclimate/commit/e9a7e92008f79a315185f105374ca70b3d16a034)), closes [#279](https://github.com/cmroche/greeclimate/issues/279)

## [4.3.4](https://github.com/cmroche/greeclimate/compare/v4.3.3...v4.3.4) (2026-12-03)


### Bug Fixes

* **device:** require known units for AC temperature writes ([#290](https://github.com/cmroche/greeclimate/issues/290)) ([6ad68a1](https://github.com/cmroche/greeclimate/commit/6ad68a195a1761810eaad2e677aa987b76b317e2)), closes [#120](https://github.com/cmroche/greeclimate/issues/120)

## [4.3.3](https://github.com/cmroche/greeclimate/compare/v4.3.2...v4.3.3) (2026-12-02)


### Bug Fixes

* **device:** restore buzzer control on newer WB05RT13 firmware ([#289](https://github.com/cmroche/greeclimate/issues/289)) ([55fca0d](https://github.com/cmroche/greeclimate/commit/55fca0dfd0f25c1c6f24a17ecf9fa34bd51b7471)), closes [#277](https://github.com/cmroche/greeclimate/issues/277)

## [4.3.2](https://github.com/cmroche/greeclimate/compare/v4.3.1...v4.3.2) (2026-11-16)


### Bug Fixes

* return full HID from device version ([#272](https://github.com/cmroche/greeclimate/issues/272)) ([66261c6](https://github.com/cmroche/greeclimate/commit/66261c66ac7697bc29de79172a130b33a7c510ec))

## [4.3.1](https://github.com/cmroche/greeclimate/compare/v4.3.0...v4.3.1) (2026-11-15)


### Bug Fixes

* **device:** restore complete control polling for affected MIDs ([#270](https://github.com/cmroche/greeclimate/issues/270)) ([f013280](https://github.com/cmroche/greeclimate/commit/f013280f81ce662e8b4275013348d9bd5aa6a392))

# [4.3.0](https://github.com/cmroche/greeclimate/compare/v4.2.5...v4.3.0) (2026-11-13)


### Features

* **device:** expose temperature limit constants ([302942b](https://github.com/cmroche/greeclimate/commit/302942bc5512547e4e4e69e672b041843fb066d0))

## [4.2.5](https://github.com/cmroche/greeclimate/compare/v4.2.4...v4.2.5) (2026-11-12)


### Bug Fixes

* **device:** preserve unknown buzzer capability support ([#259](https://github.com/cmroche/greeclimate/issues/259)) ([1944afc](https://github.com/cmroche/greeclimate/commit/1944afcea02f3539e84ad086ad7835a3a4d7ea72))

## [4.2.4](https://github.com/cmroche/greeclimate/compare/v4.2.3...v4.2.4) (2026-11-11)


### Bug Fixes

* cover Python 3.10 and cleanly stop the emulator ([#255](https://github.com/cmroche/greeclimate/issues/255)) ([34eefba](https://github.com/cmroche/greeclimate/commit/34eefba4ce2993807a2f9919b19ef8446d58b32c))
* restore swing state polling in MID profiles ([#256](https://github.com/cmroche/greeclimate/issues/256)) ([9fce55b](https://github.com/cmroche/greeclimate/commit/9fce55b9154899665d02b37076ed7233692125de))

## [4.2.3](https://github.com/cmroche/greeclimate/compare/v4.2.2...v4.2.3) (2026-11-06)


### Bug Fixes

* select RT11 buzzer control by firmware version ([#252](https://github.com/cmroche/greeclimate/issues/252)) ([425cd43](https://github.com/cmroche/greeclimate/commit/425cd43be6bc6da46b19d3949ea9d64b9bce2335))

## [4.2.2](https://github.com/cmroche/greeclimate/compare/v4.2.1...v4.2.2) (2026-11-05)


### Bug Fixes

* poll firmware-qualified AC switch states ([#247](https://github.com/cmroche/greeclimate/issues/247)) ([46a17e4](https://github.com/cmroche/greeclimate/commit/46a17e498911882d35f6843974a9ae8706aae1d4))
* refresh firmware-qualified Air and Health states ([#249](https://github.com/cmroche/greeclimate/issues/249)) ([c7cd3ce](https://github.com/cmroche/greeclimate/commit/c7cd3cea870d0ff9e3da9340c11d75ec0c314582))
* refresh MID 10001 light and xfan states ([#244](https://github.com/cmroche/greeclimate/issues/244)) ([806b93f](https://github.com/cmroche/greeclimate/commit/806b93f7e24298fe73bfd3b641c9b6744fade547))

## [4.2.1](https://github.com/cmroche/greeclimate/compare/v4.2.0...v4.2.1) (2026-11-03)


### Bug Fixes

* poll full climate state for MID 11002 and 11012 air conditioners ([#238](https://github.com/cmroche/greeclimate/issues/238)) ([e9b8cc8](https://github.com/cmroche/greeclimate/commit/e9b8cc829bbb2248e7d07bd9c81a9e23aa2feae8))

# [4.2.0](https://github.com/cmroche/greeclimate/compare/v4.1.0...v4.2.0) (2026-10-29)


### Features

* expand firmware recognition and emulator device coverage ([#237](https://github.com/cmroche/greeclimate/issues/237)) ([651f747](https://github.com/cmroche/greeclimate/commit/651f747c445a9e05eec9403062682e511993068e))

# [4.1.0](https://github.com/cmroche/greeclimate/compare/v4.0.0...v4.1.0) (2026-10-24)


### Features

* **emulator:** add new device profiles ([#233](https://github.com/cmroche/greeclimate/issues/233)) ([e5503ae](https://github.com/cmroche/greeclimate/commit/e5503aea1379c25e2cb4a81d0075179cdb1085f2))
* **gateway:** add explicit child enumeration and raw controls ([#234](https://github.com/cmroche/greeclimate/issues/234)) ([0040757](https://github.com/cmroche/greeclimate/commit/004075717018d647a64b92fc8d69f11031089247))

# [4.0.0](https://github.com/cmroche/greeclimate/compare/v3.7.0...v4.0.0) (2026-10-23)


### Bug Fixes

* **release:** recognize breaking-change headers ([a7fcb14](https://github.com/cmroche/greeclimate/commit/a7fcb14facd2ac9366dcbb81772383082bbb1b0c))


### BREAKING CHANGES

* **release:** Establish 4.0.0 as the compatibility boundary for the API changes shipped in yanked 3.7.0. Device now provides transport and raw properties only; use create_device() or AirConditionerDevice, DehumidifierDevice, and AirToWaterDevice for typed controls. DeviceProfile now matches firmware codes rather than exact HIDs or version floors; migrate optional constructor traits to keyword arguments. See README.md and docs/HIDS.md for migration guidance.

# [3.7.0](https://github.com/cmroche/greeclimate/compare/v3.6.0...v3.7.0) (2026-10-23)


### Features

* add air-to-water support ([#231](https://github.com/cmroche/greeclimate/issues/231)) ([9e18224](https://github.com/cmroche/greeclimate/commit/9e182243995a207c188df91eaf8b6c558f5945d2))
* **device:** expose MID-based device capabilities ([#230](https://github.com/cmroche/greeclimate/issues/230)) ([61edacf](https://github.com/cmroche/greeclimate/commit/61edacff5c2ed78a4268fbfe978d0f721049300b))

# [3.6.0](https://github.com/cmroche/greeclimate/compare/v3.5.3...v3.6.0) (2026-10-23)


### Bug Fixes

* authenticate CipherV2 response tags ([#224](https://github.com/cmroche/greeclimate/issues/224)) ([6cb5140](https://github.com/cmroche/greeclimate/commit/6cb5140f26ddfdf97243f1397bcf4da686a35fa9))
* cancel in-flight discovery on close ([#220](https://github.com/cmroche/greeclimate/issues/220)) ([4e652b8](https://github.com/cmroche/greeclimate/commit/4e652b88cafd2604fe0bcc1cc509a6edada7c700))
* enforce target humidity bounds ([#222](https://github.com/cmroche/greeclimate/issues/222)) ([44d57bc](https://github.com/cmroche/greeclimate/commit/44d57bcee2ed4c10043f4215d357620a358a4b9a))
* move CipherV2 packet dumps to debug logging ([#223](https://github.com/cmroche/greeclimate/issues/223)) ([1cb4804](https://github.com/cmroche/greeclimate/commit/1cb4804111ab86e5b2700fca6bcdabaee622e762))
* preserve application logging on import ([#218](https://github.com/cmroche/greeclimate/issues/218)) ([a011111](https://github.com/cmroche/greeclimate/commit/a011111fcc439c7b5958acc30cf144aac6b6d7cd))
* preserve pending commands across state and send races ([#219](https://github.com/cmroche/greeclimate/issues/219)) ([06304fc](https://github.com/cmroche/greeclimate/commit/06304fc3ac8feee4ea55d887b5befe00f43a41be))
* validate response arrays before state dispatch ([#221](https://github.com/cmroche/greeclimate/issues/221)) ([74f9455](https://github.com/cmroche/greeclimate/commit/74f945523419514f1bf93decf88a18a35be43b15))


### Features

* **device:** log MID and HID on first receipt ([#225](https://github.com/cmroche/greeclimate/issues/225)) ([ef74e63](https://github.com/cmroche/greeclimate/commit/ef74e637ee510776b41620d55aa6b30fea40012c))
* **device:** support explicit raw properties and status queries ([#226](https://github.com/cmroche/greeclimate/issues/226)) ([7440f72](https://github.com/cmroche/greeclimate/commit/7440f72e9f9df8413cad640e011469cf50e83a5e))

## [3.5.3](https://github.com/cmroche/greeclimate/compare/v3.5.2...v3.5.3) (2026-10-20)


### Bug Fixes

* **device:** gate buzzer commands by firmware profile ([#209](https://github.com/cmroche/greeclimate/issues/209)) ([a954e24](https://github.com/cmroche/greeclimate/commit/a954e24c52c53b7efade1480656d799c6093f11d))

## [3.5.2](https://github.com/cmroche/greeclimate/compare/v3.5.1...v3.5.2) (2026-10-19)


### Bug Fixes

* **deps:** restore PyCryptodome 3.x compatibility ([#208](https://github.com/cmroche/greeclimate/issues/208)) ([a841ceb](https://github.com/cmroche/greeclimate/commit/a841ceb765f7394e8dade7d5f4b315d4ad24c87b))

## [3.5.1](https://github.com/cmroche/greeclimate/compare/v3.5.0...v3.5.1) (2026-10-19)


### Bug Fixes

* **discovery:** preserve first-observed MAC spelling in DeviceInfo ([#207](https://github.com/cmroche/greeclimate/issues/207)) ([5de780a](https://github.com/cmroche/greeclimate/commit/5de780ae688ad64037be6fce159cd247b1658463))

# [3.5.0](https://github.com/cmroche/greeclimate/compare/v3.4.1...v3.5.0) (2026-10-19)


### Features

* **emulator:** log decrypted payloads instead of encrypted wire data ([#204](https://github.com/cmroche/greeclimate/issues/204)) ([629279e](https://github.com/cmroche/greeclimate/commit/629279ed12275ac7ba26ac302f7bd43a4523f39e))

## [3.4.1](https://github.com/cmroche/greeclimate/compare/v3.4.0...v3.4.1) (2026-10-17)


### Bug Fixes

* **release:** publish packages with provenance attestations ([237e5bf](https://github.com/cmroche/greeclimate/commit/237e5bf871cf8a1dd4d5d81dd375aaa31c815014))

# [3.4.0](https://github.com/cmroche/greeclimate/compare/v3.3.0...v3.4.0) (2026-10-17)


### Features

* **device:** select status polling presets by MID ([#200](https://github.com/cmroche/greeclimate/issues/200)) ([4a602eb](https://github.com/cmroche/greeclimate/commit/4a602eb3d4f0dc877c8c8b7f696667793e8d5d2f))
* **emulator:** replace MicroPython emulator with PC simulator ([#201](https://github.com/cmroche/greeclimate/issues/201)) ([6e9b4bc](https://github.com/cmroche/greeclimate/commit/6e9b4bcbdbfca5c9da1d1a20b6f59c61aa9c8e40))

# [3.3.0](https://github.com/cmroche/greeclimate/compare/v3.2.2...v3.3.0) (2026-10-17)


### Features

* improved temperature offset learning with device quirks ([#199](https://github.com/cmroche/greeclimate/issues/199)) ([899a4bb](https://github.com/cmroche/greeclimate/commit/899a4bbb428b838dff39a54bd57d1c80f9f9a6fd)), closes [#197](https://github.com/cmroche/greeclimate/issues/197)

## [3.2.2](https://github.com/cmroche/greeclimate/compare/v3.2.1...v3.2.2) (2026-10-14)


### Bug Fixes

* add target_addresses discovery parameter ([#195](https://github.com/cmroche/greeclimate/issues/195)) ([7108f50](https://github.com/cmroche/greeclimate/commit/7108f5048ce0e55188b02c8120ad8323bb7bea80))

## [3.2.1](https://github.com/cmroche/greeclimate/compare/v3.2.0...v3.2.1) (2026-10-09)


### Bug Fixes

* fall back to CipherV2 when Discovery can't decrypt a scan reply with CipherV1 ([#177](https://github.com/cmroche/greeclimate/issues/177)) ([e788cf1](https://github.com/cmroche/greeclimate/commit/e788cf11b5a49c29e32b0c01da38add43a91cd42)), closes [home-assistant/core#82452](https://github.com/home-assistant/core/issues/82452) [home-assistant/core#148458](https://github.com/home-assistant/core/issues/148458)
* handle mixed-case bind responses ([2dbfc81](https://github.com/cmroche/greeclimate/commit/2dbfc81471739194de312c1c69d891ca35a7412c))
* replace netifaces with ifaddr ([#193](https://github.com/cmroche/greeclimate/issues/193)) ([02eb7a2](https://github.com/cmroche/greeclimate/commit/02eb7a2c1231176b6a05867d2a6b1fbc0ff3819f))

# [3.2.0](https://github.com/cmroche/greeclimate/compare/v3.1.1...v3.2.0) (2026-06-11)


### Features

* add buzzer property to control device beep on commands ([8c0a824](https://github.com/cmroche/greeclimate/commit/8c0a82436b2625dc5dc382566923c7953fe7fe85))
* add buzzer property to control device beep on commands ([1735ddf](https://github.com/cmroche/greeclimate/commit/1735ddfd3ec9c62e4e19c6610e9d8cadfe457663)), closes [#106](https://github.com/cmroche/greeclimate/issues/106)

## [3.1.1](https://github.com/cmroche/greeclimate/compare/v3.1.0...v3.1.1) (2026-06-11)


### Reverts

* Revert "feat: Add support for beep on/off (not supported on all devices)" ([fbb22a2](https://github.com/cmroche/greeclimate/commit/fbb22a2d7df1785433158bea1fe73905fd64a97d))

# [3.1.0](https://github.com/cmroche/greeclimate/compare/v3.0.0...v3.1.0) (2026-06-11)


### Bug Fixes

* dirty beep setting ([07b5cc2](https://github.com/cmroche/greeclimate/commit/07b5cc2108b39e5e92e3d5be63bf3dd6439a67c7))


### Features

* Add support for beep on/off (not supported on all devices) ([eb9f6a0](https://github.com/cmroche/greeclimate/commit/eb9f6a076c4b9a11868e13284359bfa927ad0201))

# [3.0.0](https://github.com/cmroche/greeclimate/compare/v2.1.4...v3.0.0) (2026-06-10)


* feat!: drop Python 3.8 and 3.9 support ([17e5d7a](https://github.com/cmroche/greeclimate/commit/17e5d7a91728077e08c59eb06345fb7b30149f8c))


### BREAKING CHANGES

* Python 3.8 and 3.9 are no longer supported; package metadata and CI now start at Python 3.10.

## [2.1.4](https://github.com/cmroche/greeclimate/compare/v2.1.3...v2.1.4) (2026-01-10)


### Bug Fixes

* incorrect type hinting on device properties, and inconsistent behaviour on bool properties ([b6004ea](https://github.com/cmroche/greeclimate/commit/b6004eabd85c7541812d75150d75ae45765e6f89))

## [2.1.3](https://github.com/cmroche/greeclimate/compare/v2.1.2...v2.1.3) (2026-01-10)


### Bug Fixes

* handle missing 'val' key in RESULT response and update test coverage ([#132](https://github.com/cmroche/greeclimate/issues/132)) ([a72bfd3](https://github.com/cmroche/greeclimate/commit/a72bfd34951e205203c8cfad8529f0f32fc7ba06))

## [2.1.2](https://github.com/cmroche/greeclimate/compare/v2.1.1...v2.1.2) (2026-01-10)


### Bug Fixes

* only clear dirty state on successful push_state_update() ([a9d7107](https://github.com/cmroche/greeclimate/commit/a9d71078558bd9a8b5190f479a7ba369f8f8ec05))

## [2.1.1](https://github.com/cmroche/greeclimate/compare/v2.1.0...v2.1.1) (2026-01-10)


### Bug Fixes

* invalid device state after bind ([#100](https://github.com/cmroche/greeclimate/issues/100)) ([07f0390](https://github.com/cmroche/greeclimate/commit/07f0390dcf15da82d35a3f25f69fe961782bf7b5))

# [2.1.0](https://github.com/cmroche/greeclimate/compare/v2.0.0...v2.1.0) (2024-08-05)


### Features

* Support GCM encryption for Gree devices ([#92](https://github.com/cmroche/greeclimate/issues/92)) ([7122cdd](https://github.com/cmroche/greeclimate/commit/7122cdd82597af82109a17bc32dcbfb97c78073c))

# [2.0.0](https://github.com/cmroche/greeclimate/compare/v1.4.6...v2.0.0) (2024-07-02)


### Features

* Full async networking ([#90](https://github.com/cmroche/greeclimate/issues/90)) ([4587984](https://github.com/cmroche/greeclimate/commit/4587984df8d01a1bc7a0b20f01590f455e361a0b))


### BREAKING CHANGES

* API calls no longer block waiting for device response, use the add
handler to listen for updates from the device.

## [1.4.6](https://github.com/cmroche/greeclimate/compare/v1.4.5...v1.4.6) (2024-06-27)


### Bug Fixes

* Quiet mode to set value 2 not 1 ([#88](https://github.com/cmroche/greeclimate/issues/88)) ([129a190](https://github.com/cmroche/greeclimate/commit/129a1905940a0c723dce4890e6d567346967137c)), closes [#87](https://github.com/cmroche/greeclimate/issues/87)

## [1.4.5](https://github.com/cmroche/greeclimate/compare/v1.4.4...v1.4.5) (2024-06-27)


### Bug Fixes

* use of Queue where Event was expected ([#85](https://github.com/cmroche/greeclimate/issues/85)) ([9dfcdbb](https://github.com/cmroche/greeclimate/commit/9dfcdbb9ae65b2c5e2f4c753e1fe7e6fa7de70a3))

## [1.4.4](https://github.com/cmroche/greeclimate/compare/v1.4.3...v1.4.4) (2024-06-27)


### Bug Fixes

* twine upload error ([#84](https://github.com/cmroche/greeclimate/issues/84)) ([f097886](https://github.com/cmroche/greeclimate/commit/f097886cc39cca1beb20188cf8e762f121874cdf))

## [1.4.3](https://github.com/cmroche/greeclimate/compare/v1.4.2...v1.4.3) (2024-06-26)


### Bug Fixes

* Check for v4 temperature records ([#69](https://github.com/cmroche/greeclimate/issues/69)) ([#81](https://github.com/cmroche/greeclimate/issues/81)) ([f4882c1](https://github.com/cmroche/greeclimate/commit/f4882c1e6e3bbad5b62a5c6284ec6dbc26131d3d))

## [1.4.2](https://github.com/cmroche/greeclimate/compare/v1.4.1...v1.4.2) (2024-06-26)


### Bug Fixes

* Fahrenheit conversion inconsistencies ([#73](https://github.com/cmroche/greeclimate/issues/73)) ([f09f3f1](https://github.com/cmroche/greeclimate/commit/f09f3f1433968269027ea1d27259c09bc787df43))

## [1.4.1](https://github.com/cmroche/greeclimate/compare/v1.4.0...v1.4.1) (2023-02-05)


### Bug Fixes

* Allow socket reuse for discovery ([#64](https://github.com/cmroche/greeclimate/issues/64)) ([db819b4](https://github.com/cmroche/greeclimate/commit/db819b496c98f89330debd5668d3f0bfff729441))

# [1.4.0](https://github.com/cmroche/greeclimate/compare/v1.3.0...v1.4.0) (2022-12-03)


### Features

* Add device properties for dehumidifiers ([#62](https://github.com/cmroche/greeclimate/issues/62)) ([0e2a084](https://github.com/cmroche/greeclimate/commit/0e2a0846a2dd4ed5221c5861f5e5cd857a2dca2b))

# [1.3.0](https://github.com/cmroche/greeclimate/compare/v1.2.1...v1.3.0) (2022-08-06)


### Features

* Support manually passing bcast addresses to device scan ([b57dbd5](https://github.com/cmroche/greeclimate/commit/b57dbd50d95d92479550592378f61372754a6fe9))

## [1.2.1](https://github.com/cmroche/greeclimate/compare/v1.2.0...v1.2.1) (2022-06-05)


### Bug Fixes

* Bump semver-regex from 3.1.3 to 3.1.4 ([#54](https://github.com/cmroche/greeclimate/issues/54)) ([fdfa0f6](https://github.com/cmroche/greeclimate/commit/fdfa0f6a8eb362a2956cdc5d83eb7b61e93229e5))

# [1.2.0](https://github.com/cmroche/greeclimate/compare/v1.1.1...v1.2.0) (2022-05-22)


### Features

* Adding check and raise error when trying to convert out of range temp ([1bddf8b](https://github.com/cmroche/greeclimate/commit/1bddf8b7b34b7c1889812ff5c5e89128a1a365ce))

## [1.1.1](https://github.com/cmroche/greeclimate/compare/v1.1.0...v1.1.1) (2022-04-08)


### Bug Fixes

* Allow min temps down to 8C or 46F ([#52](https://github.com/cmroche/greeclimate/issues/52)) ([b957e0f](https://github.com/cmroche/greeclimate/commit/b957e0f33a2578f229f5e016b42349f561bd898e))
* Bump minimist from 1.2.5 to 1.2.6 ([#50](https://github.com/cmroche/greeclimate/issues/50)) ([95892e4](https://github.com/cmroche/greeclimate/commit/95892e4c8619daad72081b40f1c077149341cfbd))

# [1.1.0](https://github.com/cmroche/greeclimate/compare/v1.0.3...v1.1.0) (2022-03-06)


### Features

* Check firmware version from temperature report ([#49](https://github.com/cmroche/greeclimate/issues/49)) ([cd6a25f](https://github.com/cmroche/greeclimate/commit/cd6a25f9556e6fd3d4871ac86883d114fc1e9b9e))

## [1.0.3](https://github.com/cmroche/greeclimate/compare/v1.0.2...v1.0.3) (2022-02-13)


### Bug Fixes

* Add version from PyPI release to setup.cfg ([#47](https://github.com/cmroche/greeclimate/issues/47)) ([61e916a](https://github.com/cmroche/greeclimate/commit/61e916a9578bea2c5f100708ea208c823356ad94))

## [1.0.2](https://github.com/cmroche/greeclimate/compare/v1.0.1...v1.0.2) (2022-01-14)


### Bug Fixes

* Devices with NULL name use mac instead ([#44](https://github.com/cmroche/greeclimate/issues/44)) ([153cc32](https://github.com/cmroche/greeclimate/commit/153cc328dbfb2975f221bedc959e57754e993702))
* Handle undefined bcast or peer IPs from Wireshark ([#45](https://github.com/cmroche/greeclimate/issues/45)) ([e28eb83](https://github.com/cmroche/greeclimate/commit/e28eb83a3ec5a06f3b69affda5411de485f5ded2))

## [1.0.1](https://github.com/cmroche/greeclimate/compare/v1.0.0...v1.0.1) (2021-12-30)


### Bug Fixes

* Add overrides for MTK device IDs ([#41](https://github.com/cmroche/greeclimate/issues/41)) ([c036fd4](https://github.com/cmroche/greeclimate/commit/c036fd4c58703d152bee282d23caac6a81875a29))

# 1.0.0 (2021-11-21)


### Bug Fixes

* Support no "val" protocol variation ([f1993e1](https://github.com/cmroche/greeclimate/commit/f1993e1c6a582d701bf7b354f3b60e7e229f939a))
