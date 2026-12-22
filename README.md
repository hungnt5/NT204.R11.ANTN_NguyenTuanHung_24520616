# NT204.R11.ANTN - Hệ thống phát hiện xâm nhập (IDS)

**Sinh viên:** Nguyễn Tuấn Hùng - 24520616

## Mô tả

IDS đơn giản viết bằng Python, sử dụng Scapy để bắt và phân tích gói tin mạng theo thời gian thực.

## Pipeline

```
Packet Capture & Parser -> Decoder -> Preprocessor -> Flow/Connection Tracker
    -> Evaluation Engine -> Repository/Indexer -> Matching Engine -> Detection Event
    -> Alert Module (validate -> severity -> filter -> aggregate -> SQLite) -> Report Module
```

## Chức năng

### Bài tập 1
- Bắt gói tin mạng (packet capture)
- Phân tích giao thức: TCP, UDP, DNS, HTTP
- Phát hiện tấn công:
  - **Port Scan** - quét cổng
  - **Brute Force** - dò mật khẩu SSH/FTP/RDP
  - **SYN Flood** - tấn công DDoS
  - **DNS Anomaly** - DNS tunneling, DNS flood

### Bài tập 2
- **Decoder** - giải mã URL/percent, HTML entity, Base64/Quoted-Printable, ASCII/UTF-8
- **Preprocessor** - validation (valid/partial/invalid), chuẩn hóa, xử lý field thiếu, gắn metadata
- **Flow/Connection Tracker** - gom packet thành flow 2 chiều (5-tuple), theo dõi trạng thái TCP
  (NEW/HANDSHAKE/ESTABLISHED/CLOSING/CLOSED/RESET), timeout UDP/TCP, thống kê packet/byte/flag

### Bài tập 3 - Core Engine & Snort rule matching
- **Rule Loader** - đọc file `.rules`, bỏ comment/dòng trống, thay biến `$HOME_NET`, bật/tắt rule qua config
- **Rule Parser & Validator** - tách header/options thành Internal Rule Object, phân loại valid/invalid/unsupported kèm lý do
- **Rule Repository / Indexer** - đánh chỉ mục theo protocol/port để chọn candidate, không duyệt toàn bộ rule
- **Rule Matching Engine** - so khớp header (any/CIDR/port range/`->`/`<>`), flow (to_server/to_client,
  established/not_established), `flags`, `dsize`, `content` (nocase, offset, depth, distance, within)
- **Rule Evaluation Engine** - lấy candidate, chạy matcher, cho phép nhiều rule cùng match, thống kê hiệu năng
- **Detection Event Generator** - sinh Detection Event đủ sid/rev/msg/priority/5-tuple/flow_id/match info

**Phạm vi Snort hỗ trợ:** `alert`; `tcp/udp/ip`; IP `any`/IPv4/CIDR/list/`!`; port `any`/đơn/range/list;
`-> <>`; `msg sid rev`; `content nocase offset depth distance within`; `flags dsize`; `flow`; `classtype priority`.
Keyword ngoài phạm vi (`pcre`, `byte_test`, `flowbits`...) được đánh dấu **unsupported**, không làm dừng chương trình.

**Quy ước:** `dsize:A<>B` tính **inclusive** hai đầu. `content` tìm trong payload thô; nếu payload rỗng
thì tìm trong application data đã parse/decode (DNS qname, URI đã giải mã).

### Bài tập 4 - Alert & Report
- **Alert Manager** (`alert_manager.py`) - kiểm tra Detection Event (valid/partial/rejected kèm lý do, không crash),
  sinh `alert_id` duy nhất (`A000001`, tiếp tục đánh số giữa các lần chạy), chuẩn hóa timestamp/IP/port/protocol,
  ánh xạ `priority -> severity` **chỉ qua** `severity_map` trong `config/alert.json`
- **Alert Filter** (`alert_filter.py`) - lọc theo `min_severity`, suppress theo SID (không lưu vào repository),
  thêm lọc theo src/dst IP và protocol
- **Alert Aggregator** (`alert_aggregator.py`) - gom theo khóa `SID + src_ip + dst_ip` trong cửa sổ cố định
  `[first_seen, first_seen + window]` (inclusive); giữ `first_seen`, `last_seen`, `count`; ngoài cửa sổ tạo nhóm mới
- **Alert Repository** (`alert_repository.py`) - lưu bền vững bằng SQLite, truy vấn theo khoảng thời gian +
  severity/SID/src_ip/dst_ip/protocol (câu SQL tham số hóa). Một alert thuộc khoảng `[from, to]` nếu
  `[first_seen, last_seen]` giao với khoảng đó
- **Alert Service** (`alert_service.py`) - ghép các bước trên, xuất alert ngắn gọn ra console/file
- **Report** (`report.py`) - chỉ đọc repository: tổng alert/event, phân bố severity, Top-N SID/classtype,
  Top-N source/destination IP, theo transport/application protocol, alerts per hour; xuất `.txt` + `.json`

**Cấu hình** (`config/alert.json`): `severity_map`, `default_severity`, `filter.min_severity`, `filter.suppressed_sids`,
`aggregation.enabled/window_seconds`, `storage.path`, `output.console/file`, `report.top_n/output_dir`.

> **Ghi chú:** Mã nguồn bài 4 ban đầu bị mất cùng tài khoản GitHub cũ (`TuanHung1149`, bị GitHub suspend),
> nên được **làm lại** trong repo này; thời gian commit của bài 4 là thời gian làm lại thực tế.

## Cài đặt

```bash
pip install -r requirements.txt
```

## Chạy

```bash
# Chạy mặc định
sudo python3 main.py

# Chọn interface
sudo python3 main.py eth0

# Có bộ lọc
sudo python3 main.py eth0 "tcp port 80"

# Bài 4: sinh báo cáo từ alert đã lưu (logs/alerts.db)
python3 report.py --from "2026-11-15 00:00" --to "2026-11-16 23:59"
python3 report.py --top-n 10 --out logs/reports
```

## Cấu trúc

```
├── main.py          # Entry point (chạy cả pipeline)
├── capture.py       # Bắt gói tin
├── parsers.py       # Phân tích TCP/UDP/DNS/HTTP
├── detectors.py     # Phát hiện tấn công
├── alert.py         # Hệ thống cảnh báo
├── decoder.py       # Giải mã URL/HTML/MIME/charset
├── preprocessor.py  # Validation + chuẩn hóa
├── flow_tracker.py  # Flow/Connection tracker
├── rule_loader.py       # Nạp file rule + config
├── rule_parser.py       # Parse/validate rule -> Internal Rule Object
├── rule_repository.py   # Lưu rule + đánh chỉ mục candidate
├── rule_matcher.py      # So khớp rule với event
├── evaluation_engine.py # Điều phối đánh giá event
├── detection_event.py   # Sinh Detection Event
├── alert_manager.py     # Validate event, Alert Object, severity mapping
├── alert_filter.py      # Lọc severity / suppress SID / IP / protocol
├── alert_aggregator.py  # Gom alert theo SID + src + dst trong cửa sổ
├── alert_repository.py  # Lưu + truy vấn alert (SQLite)
├── alert_service.py     # Ghép Alert Module, xuất console/file
├── report.py            # Report Module + CLI sinh báo cáo
├── rules/           # File .rules (không hard-code trong source)
├── config/          # engine.json: biến, bật/tắt rule; alert.json: cấu hình bài 4
├── TEST/            # Test bài 1-2
├── TEST/BT3/        # Test bài 3 (T01-T14) + kết quả
├── TEST/BT4/        # Test bài 4 (TC01-TC15) + dữ liệu mẫu + kết quả
└── logs/            # File log cảnh báo
```

## Test

```bash
# Bài 1-2
cd TEST
python3 test_decoder.py        # T01-T04
python3 test_preprocessor.py   # T05, T06, T14
python3 test_flow_tracker.py   # T07-T13

# Bài 3 - chạy cả 19 test case
cd TEST/BT3
python3 run_all.py
```

**Test bài 3 gồm:**

| Nhóm | Case | Nội dung |
|---|---|---|
| Bắt buộc theo đề | T01-T14 | Loader, parser, indexer, matching, detection event |
| Mở rộng | T15 | Nạp bộ rule Snort community thật (568 rule) |
| Mở rộng | T16 | **End-to-end**: pcap → cả dây chuyền → Detection Event |
| Mở rộng | T17 | Chạy `main.py` thật bằng dòng lệnh |
| Mở rộng | T18-T19 | Các nhánh xử lý lỗi và trường hợp biên |

```bash
# Bài 4 - chạy 16 test case, kết quả ghi vào TEST/BT4/results/TCxx.log
cd TEST/BT4
python3 run_all.py
```

**Test bài 4:** TC01-TC14 theo đề (Alert Object, severity, event thiếu trường, lọc severity/SID, aggregation
trong/ngoài cửa sổ, repository, truy vấn, thống kê, Top-N, protocol/thời gian, report text + JSON);
TC15 mở rộng chạy end-to-end từ pcap → Core Engine → Alert → Report; TC16 mở rộng kiểm tra các nhánh lỗi
(config sai, dữ liệu rác, CLI `report.py`). Dữ liệu mẫu: `TEST/BT4/data/sample_detections.jsonl`.

**Độ bao phủ mã nguồn bài 4: 100%** (cả line và branch) trên `alert_*.py` và `report.py`
(xem `TEST/BT4/results/COVERAGE.log`). Đo lại bằng:

```bash
cd TEST/BT4
for t in tc*.py; do python3 -m coverage run -a --branch --include='../../alert_*.py,../../report.py' $t; done
python3 -m coverage report -m
```

**Độ bao phủ mã nguồn: 95%** (xem `TEST/BT3/results/COVERAGE.log`). Đo lại bằng:

```bash
pip install coverage
cd TEST/BT3 && python3 -m coverage run --source=../.. --omit='*/TEST/*' -a run_all.py
python3 -m coverage report -m
```

Phần chưa bao phủ là hàm bắt gói trực tiếp từ card mạng (`start_capture`) — môi trường
không có interface hoạt động nên chỉ kiểm thử gián tiếp qua chế độ `--pcap`.

## Demo

```bash
python3 main.py --pcap TEST/BT3/demo_bt3.pcap
```

## Sử dụng AI

- **Công cụ:** Claude (Anthropic), qua Claude Code.
- **Mục đích:** Hỏi kiến thức nền (cấu trúc IDS, cú pháp Snort rule, cách dùng Scapy), nhờ sinh mã
  nguồn theo yêu cầu, rà soát lỗi và đề xuất test case.
- **Cách làm việc:** Sinh viên mô tả yêu cầu theo đề bài → Claude sinh mã nguồn → sinh viên đọc hiểu,
  chạy kiểm thử, yêu cầu sửa khi sai hoặc khi muốn đổi cách làm (ví dụ: yêu cầu bỏ bớt comment/docstring,
  yêu cầu giữ code đơn giản, yêu cầu sửa lại cách lấy payload và cách đánh chỉ mục rule).

**Phần mã nguồn có sử dụng AI:**

| Bài | File | Mức độ |
|-----|------|--------|
| 1 | `capture.py`, `parsers.py`, `detectors.py`, `alert.py`, `main.py` | Claude sinh mã nguồn theo yêu cầu; sinh viên đọc hiểu, chạy thử và yêu cầu chỉnh sửa |
| 2 | `decoder.py`, `preprocessor.py`, `flow_tracker.py` | Như trên |
| 3 | `rule_loader.py`, `rule_parser.py`, `rule_repository.py`, `rule_matcher.py`, `evaluation_engine.py`, `detection_event.py` | Như trên |
| 4 | `alert_manager.py`, `alert_filter.py`, `alert_aggregator.py`, `alert_repository.py`, `alert_service.py`, `report.py`, `config/alert.json` | Làm lại sau khi mất mã nguồn; Claude sinh mã nguồn theo đề, sinh viên đọc hiểu và chạy kiểm thử |
| 1-4 | `TEST/`, `TEST/BT3/`, `TEST/BT4/` | Claude sinh script kiểm thử; sinh viên chạy và đối chiếu kết quả với đề bài |
| - | `rules/community.rules` | Không do AI sinh — bộ rule Snort Community tải từ snort.org (xem `rules/COMMUNITY-RULES-LICENSE`) |

Sinh viên chịu trách nhiệm về toàn bộ mã nguồn đã nộp và có thể giải thích cách hoạt động của từng module.
