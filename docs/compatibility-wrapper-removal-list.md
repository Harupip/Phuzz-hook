# Danh sách xóa compatibility wrappers

Kiểm tra ngày 2026-09-21. Tổng: **42 file đã xóa sau khi chuyển tham chiếu còn lại**. Caller hiện hành đã chuyển; test/runtime gate ghi trong plan.

Phạm vi: wrapper import/CLI tương thích cũ trong fuzzer. Không phải danh sách mọi file không dùng của repo. 33 file có tiêu đề Compatibility re-export; 8 wrapper Compatibility khác; 1 convergence/compat.py.

## Checklist file

Giữ file đích chứa code thật. Ngoại lệ: bridge.py trỏ qua compat.py, cả hai đều nằm trong danh sách xóa; caller cần chuyển thẳng sang seed_generation.convergence.convergence.

| STT | Xóa | File wrapper | File đích hiện tại | Loại |
|---|---|---|---|---|
| 1 | ☑ | [candidate.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/candidate.py) | [core/candidate.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/core/candidate.py) | Re-export |
| 2 | ☑ | [hook_energy/bootstrap_probe_runner.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/bootstrap_probe_runner.py) | [discovery/wordpress/bootstrap_probe_runner.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/discovery/wordpress/bootstrap_probe_runner.py) | CLI wrapper |
| 3 | ☑ | [hook_energy/calculator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/calculator.py) | [hook_guidance/energy/calculator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_guidance/energy/calculator.py) | Re-export |
| 4 | ☑ | [hook_energy/cli.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/cli.py) | [hook_guidance/coverage/cli.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_guidance/coverage/cli.py) | CLI wrapper |
| 5 | ☑ | [hook_energy/collector.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/collector.py) | [hook_guidance/coverage/collector.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_guidance/coverage/collector.py) | Re-export |
| 6 | ☑ | [hook_energy/entry_classifier.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/entry_classifier.py) | [discovery/entrypoints/classifier.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/discovery/entrypoints/classifier.py) | CLI wrapper |
| 7 | ☑ | [hook_energy/entrypoints.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/entrypoints.py) | [discovery/entrypoints/entrypoints.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/discovery/entrypoints/entrypoints.py) | Re-export |
| 8 | ☑ | [hook_energy/integration.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/integration.py) | [hook_guidance/integration/integration.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_guidance/integration/integration.py) | Re-export |
| 9 | ☑ | [hook_energy/method_resolution.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/method_resolution.py) | [discovery/entrypoints/method_resolution.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/discovery/entrypoints/method_resolution.py) | Re-export |
| 10 | ☑ | [hook_energy/models.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/models.py) | [hook_guidance/coverage/models.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_guidance/coverage/models.py) | Re-export |
| 11 | ☑ | [hook_energy/phuzz_config_writer.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/phuzz_config_writer.py) | [seed_generation/config/phuzz_config_writer.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/config/phuzz_config_writer.py) | Re-export |
| 12 | ☑ | [hook_energy/reporter.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/reporter.py) | [hook_guidance/coverage/reporter.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_guidance/coverage/reporter.py) | Re-export |
| 13 | ☑ | [hook_energy/rest_routes.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/rest_routes.py) | [discovery/wordpress/rest_routes.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/discovery/wordpress/rest_routes.py) | Re-export |
| 14 | ☑ | [hook_energy/seed_generation/common_generator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/common_generator.py) | [seed_generation/skeleton/common_generator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/skeleton/common_generator.py) | Re-export |
| 15 | ☑ | [hook_energy/seed_generation/config_exporter.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/config_exporter.py) | [seed_generation/config/config_exporter.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/config/config_exporter.py) | Re-export |
| 16 | ☑ | [hook_energy/seed_generation/export_cli.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/export_cli.py) | [cli/export_seeds.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/cli/export_seeds.py) | CLI wrapper |
| 17 | ☑ | [hook_energy/seed_generation/generator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/generator.py) | [seed_generation/source_assisted/static_generator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/source_assisted/static_generator.py) | Alias class |
| 18 | ☑ | [hook_energy/seed_generation/importer.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/importer.py) | [seed_generation/skeleton/importer.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/skeleton/importer.py) | Re-export |
| 19 | ☑ | [hook_energy/seed_generation/input_extractor.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/input_extractor.py) | [seed_generation/source_assisted/input_extractor.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/source_assisted/input_extractor.py) | Re-export |
| 20 | ☑ | [hook_energy/seed_generation/models.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/models.py) | [seed_generation/skeleton/models.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/skeleton/models.py) | Re-export |
| 21 | ☑ | [hook_energy/seed_generation/pipeline.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/pipeline.py) | [seed_generation/pipeline/pipeline.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/pipeline/pipeline.py) | Re-export |
| 22 | ☑ | [hook_energy/seed_generation/pipeline_cli.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/pipeline_cli.py) | [cli/entrypoint_pipeline.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/cli/entrypoint_pipeline.py) | CLI wrapper |
| 23 | ☑ | [hook_energy/seed_generation/seed_to_config_cli.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/seed_to_config_cli.py) | [cli/seed_to_config.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/cli/seed_to_config.py) | CLI wrapper |
| 24 | ☑ | [hook_energy/seed_generation/source_resolver.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/source_resolver.py) | [seed_generation/source_assisted/source_resolver.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/source_assisted/source_resolver.py) | Re-export |
| 25 | ☑ | [hook_energy/seed_generation/stale_check.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/stale_check.py) | [seed_generation/verification/stale_check.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/verification/stale_check.py) | Re-export |
| 26 | ☑ | [hook_energy/seed_generation/static_generator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/static_generator.py) | [seed_generation/source_assisted/static_generator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/source_assisted/static_generator.py) | Re-export |
| 27 | ☑ | [hook_energy/seed_generation/zend_runtime/artifact_retention.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/zend_runtime/artifact_retention.py) | [artifacts/retention/generated_runs.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/artifacts/retention/generated_runs.py) | CLI wrapper |
| 28 | ☑ | [hook_energy/seed_generation/zend_runtime/bridge.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/zend_runtime/bridge.py) | [seed_generation/convergence/compat.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/convergence/compat.py) | Re-export |
| 29 | ☑ | [hook_energy/seed_generation/zend_runtime/candidate_generator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/zend_runtime/candidate_generator.py) | [seed_generation/skeleton/candidate_generator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/skeleton/candidate_generator.py) | Re-export |
| 30 | ☑ | [hook_energy/seed_generation/zend_runtime/cmplog.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/zend_runtime/cmplog.py) | [fuzz_guidance/cmplog/hints.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/fuzz_guidance/cmplog/hints.py) | Re-export |
| 31 | ☑ | [hook_energy/seed_generation/zend_runtime/export_cli.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_generation/zend_runtime/export_cli.py) | [cli/export_zend_seeds.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/cli/export_zend_seeds.py) | CLI wrapper |
| 32 | ☑ | [hook_energy/seed_validator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/seed_validator.py) | [seed_generation/verification/seed_validator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/verification/seed_validator.py) | CLI wrapper |
| 33 | ☑ | [hook_energy/state.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_energy/state.py) | [hook_guidance/coverage/state.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/hook_guidance/coverage/state.py) | Re-export |
| 34 | ☑ | [mutator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/mutator.py) | [core/mutator.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/core/mutator.py) | Re-export |
| 35 | ☑ | [scoring.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/scoring.py) | [core/scoring.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/core/scoring.py) | Re-export |
| 36 | ☑ | [seed_generation/convergence/compat.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/convergence/compat.py) | [seed_generation/convergence/convergence.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/convergence/convergence.py) | Re-export |
| 37 | ☑ | [utils.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/utils.py) | [core/utils.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/core/utils.py) | Re-export |
| 38 | ☑ | [vulncheck.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/vulncheck.py) | [core/vulncheck.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/core/vulncheck.py) | Re-export |
| 39 | ☑ | [zend_discovery/convergence.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/zend_discovery/convergence.py) | [seed_generation/convergence/convergence.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/convergence/convergence.py) | Re-export |
| 40 | ☑ | [zend_discovery/parameter_seeds.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/zend_discovery/parameter_seeds.py) | [seed_generation/parameters/parameter_seeds.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/parameters/parameter_seeds.py) | Re-export |
| 41 | ☑ | [zend_discovery/rest_runtime.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/zend_discovery/rest_runtime.py) | [instrumentation/zend/rest/runtime.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/instrumentation/zend/rest/runtime.py) | Re-export |
| 42 | ☑ | [zend_discovery/source_materializer.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/zend_discovery/source_materializer.py) | [seed_generation/source_assisted/source_materializer.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/seed_generation/source_assisted/source_materializer.py) | Re-export |

## Chỗ cần sửa đi kèm

- [x] [tests/test_seed_to_config_exporter.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/tests/test_seed_to_config_exporter.py): Đổi import merge_enriched_seeds từ bridge cũ sang seed_generation.convergence.convergence.
- [x] [tests/test_core_module_paths.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/tests/test_core_module_paths.py): Bỏ import/assert qua utils cũ; giữ test core.utils.get_file_path giải quyết đúng fuzzer root.
- [x] [tests/test_zend_discovery.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/tests/test_zend_discovery.py): Bỏ hoặc thay test_legacy_zend_bridge_is_only_compatibility_reexports vì test đọc bridge.py và compat.py sắp xóa. Giữ test chức năng convergence.
- [x] [tests/test_hook_guidance_cli_paths.py](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/fuzzer/tests/test_hook_guidance_cli_paths.py): Bỏ kiểm tra parser qua hook_energy.cli cũ; giữ kiểm tra hành vi parser đích.
- [x] [hook-aware-seed-generation.md](C:/Users/user/Desktop/Phuzz-hook/phuzz-main/code/docs/guides/hook-aware-seed-generation.md), dòng 463: đổi lệnh hook_energy\seed_validator.py sang CLI đích và kiểm tra lệnh mới.
- [x] generator.py cung cấp alias LiveHookSeedGenerator = StaticSeedGenerator: đã rà, không còn caller dùng alias cũ.
- [x] Rà toàn repo theo cả dạng module có dấu chấm và đường dẫn slash/backslash: import, mock/patch, import động, shell, Docker và tài liệu hướng dẫn. Kế hoạch lịch sử giữ làm ghi chép.

## Điều kiện chốt xóa

- [x] Chuyển mọi caller còn lại; không tạo wrapper thay thế.
- [x] Chạy CLI đích với --help và timeout hữu hạn từ working directory thực tế.
- [x] Xóa đúng các file trong bảng; giữ __init__.py và module chứa logic thật.
- [x] Chạy các test liên quan phía trên rồi bộ test fuzzer; báo pass/fail/skip riêng.
- [x] Kiểm tra diff, giữ nguyên WIP ngoài phạm vi.

## Giới hạn

Đã đọc các wrapper và xác minh toàn bộ file đích tồn tại. Kiểm tra import tĩnh trước đó chỉ bao phủ 33 re-export ban đầu trong fuzzer; tìm kiếm bổ sung đã phát hiện test/CLI/tài liệu phía trên. Chưa xác minh mọi caller động hoặc script ngoài repo. Danh sách này là kế hoạch loại bỏ tương thích cũ, không phải xác nhận có thể xóa ngay mà không cập nhật caller.
