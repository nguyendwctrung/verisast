# Chạy pilot VeriSAST trên Google Colab

Notebook chạy triage development trên một cảnh báo OWASP CWE-22 đã rà soát.
Máy Windows giữ database CodeQL, SARIF gốc và bộ dữ liệu. Notebook nhận mã
triage và đầu vào đã đóng băng qua ZIP, dùng Ollama trên GPU của Colab và lưu
manifest, phản hồi mô hình, verdict, retrieval và log thành ZIP.

## Khi Drive báo `mount failed`

1. Giữ mặc định `STORAGE = "auto"`. Notebook thử kết nối Drive trước khi
   mở hộp **Choose Files** nếu kết nối thất bại.
2. Chọn `verisast-pilot.zip` từ máy. Có thể đặt `STORAGE = "upload"` nếu
   muốn bỏ qua bước kết nối Drive.
3. Khi cell cuối kết thúc, Colab tải `session-final.zip` về trình duyệt.
   Nếu trình duyệt chặn tải, mở **Files** trong Colab và tải thủ công từ
   `/content/verisast-local/runs/<run-id>/` trước khi ngắt runtime.

Khi Drive đã kết nối, notebook đọc và lưu kết quả trên Drive. Nếu kết nối
thành công nhưng thiếu ZIP, cell báo đường dẫn cần bổ sung.

## Trên máy Windows

1. Mở PowerShell ở thư mục gốc `D:\UIT\KLTN\verisast`. Nếu đã có ZIP pilot
   mới từ workspace, có thể dùng ngay. Để đóng gói mã hiện tại trước khi commit,
   chạy lệnh sau bằng Python của dự án.

   ```powershell
   .\.venv\Scripts\python.exe .\scripts\package_colab_pilot.py --working-tree-source
   ```

2. Script tạo `artifacts/colab/verisast-pilot.zip` và thay thế gói trước sau
   khi ghi xong gói mới. Nó kiểm tra SHA-256 của
   sáu đầu vào và hai file corpus, ghi hash của mã Python và giữ nguyên
   byte của dữ liệu. Đưa một ZIP vào thư mục riêng tư
   **My Drive → VeriSAST → input** bằng giao diện upload của Drive.
3. Giữ file `VeriSAST-OWASP-Pilot-Colab.ipynb` để tải qua giao diện Colab. Giữ ZIP trong
   Drive để các phiên sau dùng lại. Có thể xóa bản upload cũ khỏi thư mục
   `input` theo nhu cầu hoặc điền chính xác tên ZIP ở `BUNDLE_NAME`.

## Trên Google Colab

1. Mở [Google Colab](https://colab.research.google.com/). Chọn
   **File → Upload notebook**, rồi chọn `VeriSAST-OWASP-Pilot-Colab.ipynb` từ máy.
2. Chọn **Runtime → Change runtime type**, chọn GPU trong mục **Hardware
   accelerator** và lưu. Giữ notebook và thư mục Drive ở chế độ riêng tư.
3. Chọn **Runtime → Run all**. Khi Colab hiện yêu cầu kết nối Drive, cấp quyền
   cho tài khoản đang giữ ZIP. Notebook tự giải nén, tạo manifest Linux,
   đối chiếu SHA-256 với manifest Windows, cài Ollama 0.40.10, tải và xác minh
   digest của model, chạy CLI rồi lưu kết quả. Luồng pilot dùng thư viện
   chuẩn Python.
4. Mở **My Drive → VeriSAST → runs → <run-id>**. Tải `b-01.zip` về máy và xem
   dòng verdict trong cell B hoặc `b-01/verdicts.jsonl` trong ZIP. Xem
   `b-01-runtime.txt` để kiểm tra cột `PROCESSOR` của `ollama ps`.
5. Notebook mặc định chạy một cặp B/C. Cell B và C in trạng thái, verdict,
   lỗi và vị trí ZIP riêng. Cell cuối xuất hồ sơ tổng hợp.
   Xem `c-01/retrieval-bundles/` và verdict của C. Để thu ba lượt độc lập
   mỗi cấu hình, đặt `REPETITIONS = 3` rồi chạy lại toàn bộ notebook. Kết quả
   đối chiếu tự động nằm trong `b-stability/` và `c-stability/` của
   `session-final.zip`. Trạng thái lặp lại và chất lượng verdict là hai
   tiêu chí riêng. Ba lượt có thể trả cùng một verdict `UNCERTAIN`.

Nếu kiểm tra hash, model digest hoặc phiên bản Ollama thất bại, xử lý đúng
đầu vào được pin rồi chạy lại toàn bộ notebook. Nếu runtime bị thu hồi,
các ZIP đã lưu trong Drive vẫn dùng được. Phiên sau tạo run ID mới.

Notebook tải gói Ollama Linux x86_64 từ bản phát hành GitHub, xác minh SHA-256
và giải nén vào runtime. Nếu bước này lỗi, mở `ollama-install.log` và
`error.txt` trong `session-final.zip` để xem chi tiết.

Nếu CLI B hoặc C thoát lỗi, xem `b-01-cli.log` hoặc `c-01-cli.log` trong
`session-final.zip`. Để thử bản sửa Python trước khi commit, tạo ZIP bằng
`package_colab_pilot.py --working-tree-source`. Gói này ghi commit nền và
SHA-256 từng file Python trong `code-provenance.json`.

## Chính sách tri thức của Variant C

Contract v3 ghi quyết định duyệt từng chunk và SHA-256 của văn bản UTF-8.
Phạm vi audit là đúng cặp finding/context OWASP CWE-22 trong pilot, được
ràng buộc bằng hash. Sáu trích đoạn đã được đối chiếu trong phạm vi này.
Quy tắc này cho phép câu giảm thiểu chung chứa từ `fixed` khi nội dung khớp
bản đã duyệt. Nếu ứng viên nằm ngoài audit hoặc chunk thiếu duyệt hay lệch
hash, C trả `UNCERTAIN`. Hồ sơ lỗi có thông tin xếp hạng và ID chunk khi
xếp hạng đã hoàn tất. Không đưa văn bản bị từ chối vào Qwen.

Contract này giữ corpus v2 và cấu hình xếp hạng đã pin. Kết quả pilot cần
có bundle được chấp nhận và phản hồi Qwen trước khi chạy ba lượt lặp.
Các cohort khác cần audit riêng trước khi được cấp quyền dùng chính sách này.

## Hồi quy trích dẫn B/C

Phiên Colab ba lượt mỗi variant được giữ trong
`artifacts/regression/colab-citation-20261130/session-final.zip` với SHA-256.
B giữ `TRUE_POSITIVE` ở cả ba lượt. C gọi Qwen thành công nhưng trả
`UNCERTAIN/invalid_citation` ở cả ba lượt.

Pilot tiếp theo dùng chung `prompts/triage-citation-v1.txt` và manifest có
hậu tố `-citation-v1`. Prompt liệt kê ID dòng hợp lệ và gọi ID của mỗi mục
retrieval là **RAG reference ID**. Trường JSON `knowledge_used`, khóa
`knowledge_id`, schema và validator verdict vẫn theo hợp đồng hiện tại.
Giữ `REPETITIONS = 1` cho cặp thử đầu tiên. Kiểm tra cả danh sách
`evidence_lines` và `knowledge_used` trong phản hồi gốc, kể cả khi validator
dừng ở lỗi đầu tiên.

## Ngân sách Qwen cho Colab

Manifest hậu tố `-citation-v1-colab-12k` pin `configs/llm-colab-12k.json`
cho B và C. Qwen nhận `num_ctx=12288`, `num_predict=1024` và timeout HTTP
240 giây. Mặc định server vẫn là 3072 token để giữ cấu hình của request
embedding BGE-M3, còn request sinh verdict truyền `num_ctx` riêng.
Giữ nguyên prompt, model, retrieval, validator và nhiệt độ của cặp trước.

Lượt cũ ghi prompt C tối đa 7.933 token và đầu ra bị cắt ở 512 token.
Mức 12.288 dành chỗ cho đầu ra 1.024 token và dư 3.331 token so với số đã
quan sát. Mức này dưới 32.768 token trong cấu hình của Qwen. Kiểm tra
`ollama ps` để xác nhận context và mức offload thực tế.

Bắt đầu bằng một cặp B/C. Mỗi file `*-tokens.json` lưu cảnh báo cắt prompt,
lý do Ollama dừng và số token. Chỉ tăng lên ba lượt sau khi cả hai không
có cảnh báo cắt prompt, kết thúc bằng `stop` và trả JSON hoàn chỉnh.
Đọc verdict và kiểm tra ID trích dẫn riêng với điều kiện token.

- [Qwen2.5-Coder-7B-Instruct](https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct)
- [Ollama Context Length](https://docs.ollama.com/context-length)
- [Ollama v0.40.10: logic cắt prompt](https://github.com/ollama/ollama/blob/v0.40.10/llm/llama_server.go)
- [Lost in the Middle, TACL 2024](https://aclanthology.org/2024.tacl-1.9/)

## Vì sao chọn ZIP và notebook có sẵn

| Phương án | Ưu điểm | Đánh đổi |
| --- | --- | --- |
| Notebook có sẵn + ZIP qua Drive | Một lần upload gói đầu vào, dùng lại được qua nhiều phiên. Có thể review notebook trong Git. Findings và contexts đi cùng snapshot mã và manifest. | Phải tạo ZIP mới khi đổi đầu vào hoặc mã nguồn. Mỗi runtime mới cần cài Ollama và tải model. |
| Clone repo trong notebook | Tiện khi phát triển thường xuyên và đã biết commit cần checkout. | Vẫn phải chuyển findings, contexts và corpus bị Git ignore. Repo private cần thêm xác thực. |
| Upload file riêng hoặc nhập từng cell | Hữu ích khi thử một lệnh độc lập. | Dễ bỏ sót file, sai cấu trúc thư mục hoặc chạy sai thứ tự. |
| Kaggle với dataset riêng tư | Có thể quản lý phiên bản ZIP và gắn lại qua các phiên. | Cần đổi cell kết nối Drive để đọc từ `/kaggle/input` và xuất sang `/kaggle/working`. Notebook này được viết cho Colab. |

Pilot xác nhận khả năng chạy triage trên môi trường notebook với đầu vào
development. Kết quả held-out cần workflow và dữ liệu đã nghiệm thu riêng.
