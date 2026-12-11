# SCRIPT THUYẾT TRÌNH TỪ CON SỐ 0 — DỰ ÁN SentiDLP (36 SLIDES)

> Gắn khớp 100% từ Slide 1 đến Slide 36 trong `Slide_SentiDLP_DevOps_TuConSo0.pptx` (đồng thời đã nhúng sẵn vào **Speaker Notes** của từng slide trong PowerPoint).

---

## Slide 1: Trang bìa — PTIT / Viện Khoa học Kỹ thuật Bưu điện

Chào cả nhóm! Hôm nay mình sẽ đi thật chậm, thật dễ hiểu từ con số 0 qua 30 slide để mọi người hiểu sạch sẽ toàn bộ dự án SentiDLP của nhóm mình: dự án làm cái gì, tại sao cần từng công nghệ, 7 mảng DevOps chạy thế nào và mỗi người sẽ tự cấu hình phần nào trên Ubuntu VMware.

---

## Slide 2: Lộ trình 5 phần

Đây là 5 chặng mình sẽ đi qua. Mọi người chưa cần nhớ thuộc lòng lệnh ngay, chỉ cần nghe để nắm ĐÚNG BẢN CHẤT: mỗi công nghệ sinh ra để giải quyết vấn đề gì. Nghe xong có câu nào chưa rõ cứ ngắt lời hỏi ngay nhé!

---

## Slide 3: Tình huống Shadow AI

Mọi người hình dung thực tế đi làm: nhân viên rất hay copy nguyên đoạn code có mật khẩu DB, hoặc file Excel chứa CCCD khách hàng dán lên ChatGPT để hỏi. Hiện tượng này gọi là Shadow AI.
DLP (Data Loss Prevention) chính là 'hệ thống gác cổng dữ liệu' đứng canh ngay trên máy nhân viên và cổng mạng để chặn đứng 4 loại dữ liệu nhạy cảm này trước khi nó kịp bay ra ngoài.

---

## Slide 4: Tại sao bắt buộc dùng AI On-Premise?

Câu này thầy cực kỳ hay hỏi! Mọi người nhớ đúng 1 ý: hệ thống DLP sinh ra để chặn dữ liệu mật bay lên cloud. Nếu mình dùng API OpenAI/Gemini thì mình lại tự tay gửi mật khẩu công ty lên cloud! Vì thế nhóm mình chạy 100% AI nội bộ (Ollama) ngay trên card đồ họa RTX 5090 của server trong nhà.

---

## Slide 5: 4 mức hành động linh hoạt

Một sản phẩm bảo mật tốt không thể cái gì cũng chặn cứng gây ức chế cho nhân viên. SentiDLP chia 4 mức từ nhẹ đến nặng: sạch thì ALLOW, dính SĐT/CCCD nhẹ thì MASK (che đi rồi cho qua), nghi tài liệu M&A thì QUARANTINE cách ly chờ SOC duyệt, còn lộ API Key hay Prompt Injection thì BLOCK và xóa sạch Clipboard ngay!

---

## Slide 6: Chuyển phần 2: KIẾN TRÚC 6 LỚP &
LÕI 3 TẦNG PHÒNG THỦ

Bây giờ mình sang Phần 2 — phần xương sống giúp các bạn hiểu kiến trúc tổng thể của cả hệ thống.

---

## Slide 7: Sơ đồ kiến trúc 6 lớp

Mọi người nhìn vào sơ đồ này từ trái sang phải: Cột 1 là người dùng & máy trạm. Cột 2 là anh lễ tân Nginx chia tải. Cột 3 là 2 quầy xử lý FastAPI chạy song song cùng đường ống 3 tầng. Cột 4 là Redis, RabbitMQ và AI GPU RTX 5090. Cột 5 là kho dữ liệu PostgreSQL, MinIO và Backup. Còn nguyên dải số 6 ở dưới đáy chính là bộ công cụ DevOps: GitHub Actions, Prometheus, Grafana, Loki và Ansible!

---

## Slide 8: Tại sao dùng 15 Container Docker?

Thầy hay hỏi: 'Sao lắm container thế, gộp lại cho gọn được không?' — Mọi người trả lời 3 ý: thứ nhất để cô lập lỗi (Worker AI sập thì Web vẫn sống), thứ hai để scale đúng chỗ nặng (chỉ nhân bản Gateway), thứ ba là đặt trần RAM/CPU bằng cgroups và tước quyền root (cap_drop ALL) cho an toàn trên server dùng chung.

---

## Slide 9: Tầng 1 — Canonicalizer & Deterministic Engine

Tầng 1 chạy siêu nhanh dưới 5 mili-giây. Điểm ăn tiền của Tầng 1 là nó KHÔNG ngây thơ quét mỗi Regex thô: nếu kẻ gian mã hóa AWS Key sang Base64 hay đổi chữ a tiếng Anh sang chữ a tiếng Nga (Homoglyph), bộ Canonicalizer sẽ giải mã lột sạch mặt nạ trước rồi mới quét Regex, Luhn và Shannon Entropy.

---

## Slide 10: Tầng 1.5 ML & Lý do không dùng LLM Guard

Tầng 1.5 dùng scikit-learn chạy thuần trên CPU chỉ mất 6.4 mili-giây và không tốn 1 MB VRAM nào. Nó giúp bắt các đoạn văn bản mật như hợp đồng M&A mà Regex không bắt được.
Nếu có ai hỏi sao không pip install llm-guard về dùng cho nhanh thì cả nhóm trả lời thẳng: llm-guard mỗi scanner là 1 model DeBERTa nặng 1.5GB VRAM, nhân theo nhiều container sẽ ngốn chục GB VRAM và làm chậm luồng chặn thời gian thực!

---

## Slide 11: Tầng 2 Ollama GPU RAG & Fail-Closed

Tầng 2 chạy trên GPU RTX 5090 chỉ mất 895ms khi model đã nóng. Điểm cực hay để trả lời thầy khi bị hỏi 'Model 3B nhỏ dễ bị Prompt Injection lừa lắm': nhóm áp dụng Spotlighting cô lập input, ép JSON schema và đặc biệt là luật Fail-Closed đơn điệu — nhìn bảng bên dưới: dù LLM có bị lừa trả về ALLOW thì kết quả cuối vẫn là BLOCK, LLM chỉ được nâng mức phạt chứ không bao giờ được hạ!

---

## Slide 12: Hai đường đi Sync và Async

Mọi người nhớ đúng 2 đường này: Đường Nhanh Sync dưới 20ms dùng để chặn Clipboard ngay lập tức mà không chờ GPU. Đường Sâu Async ~895ms đi qua RabbitMQ để quét tệp tin bằng GPU và cất file vi phạm lên MinIO.

---

## Slide 13: Chuyển phần 3: 7 TRỤ CỘT DEVSECOPS
CHUẨN MÔN HỌC

Bây giờ ta sang Phần 3 — phần ăn điểm trực tiếp của môn Thực hành DevOps. Mỗi trụ cột sau đây gắn thẳng với 1 chủ đề trong file Excel của thầy.

---

## Slide 14: Nginx Non-Root & Active-Active LB

Đây là phần của Thành viên 1: Nginx đứng ở cổng 18080 làm 3 việc — chia tải đều 50/50 giữa 2 node Gateway, chặn spam bằng limit_req_zone, và tự động chuyển hướng (Failover) nếu 1 node sập. Chú ý 2 chi tiết nhỏ nhưng rất 'pro': chạy non-root nên đặt pid ở /tmp và khóa worker_processes 2 để không bị OOM trên server nhiều CPU.

---

## Slide 15: Redis 7 vs RabbitMQ AMQP

Thầy rất thích hỏi câu này: 'Có Redis rồi sao còn cài thêm RabbitMQ?' — Các bạn nhớ đúng câu ví von: Redis như loa phát thanh (bắn rồi quên, siêu nhanh dưới 1ms để đồng bộ luật và khóa IP), còn RabbitMQ như bưu điện bảo đảm (lưu đĩa bền vững, có ký nhận Manual Ack và ngăn chứa thư lỗi DLQ để không bao giờ mất tệp cần AI quét).

---

## Slide 16: PostgreSQL pgvector & MinIO S3

Về lưu trữ, nhóm tách làm 2 kho: PostgreSQL 16 có cài thêm pgvector để lưu vừa dữ liệu bảng vừa vector của 4 bộ chính sách RAG (đỡ phải cài thêm Vector DB ngoài). Còn file nặng bị cách ly và bản backup mã hóa thì đẩy sang MinIO chuẩn S3. Đặc biệt, DB và log chỉ lưu dữ liệu đã che PII, không lưu nguyên văn mật khẩu.

---

## Slide 17: CI/CD Shift-Left trên GitHub Actions

Đây là phần Thành viên 3 phụ trách cùng Logging: mỗi lần đẩy code lên GitHub, file devsecops.yml tự động chạy 5 chốt chặn. Gitleaks bắt lộ mật khẩu trong code, Semgrep soi lỗi bảo mật tĩnh, Trivy quét lỗ hổng CVE trong Docker image (có lỗi Critical là chặn đỏ luôn), và OWASP ZAP + 12 bài test Red-Team.

---

## Slide 18: Prometheus, Alertmanager & Grafana

Đây là mảng của Thành viên 2. Các bạn phân biệt rất đơn giản: Prometheus giống như đồng hồ đo tốc độ/nhiệt độ đi gom số liệu mỗi 10 giây, Alertmanager là còi báo động khi vượt ngưỡng, còn Grafana là màn hình táp-lô vẽ thành biểu đồ. Nhớ 4 chỉ số Golden Signals trong file của thầy: Latency, Traffic, Errors và Saturation.

---

## Slide 19: Loki + Promtail vs ELK Stack

Trong file của thầy có yêu cầu so sánh ELK với Grafana Loki. Mọi người nhớ đúng 1 điểm khác biệt chí mạng: Elasticsearch đánh chỉ mục toàn bộ chữ nên ngốn hàng GB RAM, còn Loki chỉ đánh chỉ mục trên nhãn (labels) nên siêu nhẹ, chạy mượt ngay trên VMware 4GB RAM và dùng chung giao diện Grafana với Prometheus.

---

## Slide 20: Backup AES-256 & RTO/RPO

Đây là nửa đầu nhiệm vụ của Thành viên 4. Mọi người nhớ phân biệt 2 chữ dễ nhầm: RTO là 'mất bao lâu để cứu sống lại hệ thống' (mình đo được dưới 10 giây), còn RPO là 'chấp nhận mất tối đa bao nhiêu phút dữ liệu cũ'. Và nhớ nói rõ file backup của mình được mã hóa AES-256 ngay trên đường ống, không để lộ file SQL thô.

---

## Slide 21: Ansible IaC & Zero Trust Server

Nửa sau của Thành viên 4 là Ansible — công cụ tự động hóa cấu hình server bằng file YAML. Đặc tính vàng phải nhớ là Idempotent (chạy bao nhiêu lần vẫn cho đúng 1 kết quả, lần 2 ra changed=0). Còn bên phải là cách nhóm bảo mật server GPU thật: chặn sau VPN và khóa hết trang quản trị vào 127.0.0.1 dùng SSH Tunnel.

---

## Slide 22: Chuyển phần 4: KỊCH BẢN KIỂM THỬ CHI TIẾT,
DEMO THẬT & POST-MORTEM

Phần 4 là phần chứng minh bằng số liệu và kịch bản kiểm thử thật chứ không chỉ nói lý thuyết. Mình sẽ giải thích rõ nhóm đã test những gì, test bằng cách nào và kết quả ra sao.

---

## Slide 23: Kịch bản Red-Team Phần 1 (Ca 01–06)

Để chứng minh lõi bảo mật hoạt động thật, nhóm viết script redteam_test.py gồm 12 kịch bản tấn công tự động. 6 ca đầu tập trung vào dữ liệu nhạy cảm và kỹ thuật lách luật: cực kỳ chú ý Ca 01 — mã vận đơn 12 số phải cho ALLOW để chứng minh hệ thống KHÔNG báo động giả như Regex ngây thơ; còn Ca 05 và 06 kẻ gian mã hóa Base64/Hex thì Canonicalizer tự động giải mã lột mặt nạ rồi chặn đứng!

---

## Slide 24: Kịch bản Red-Team Phần 2 (Ca 07–12)

6 ca tiếp theo đánh thẳng vào các lỗ hổng AI hiện đại (OWASP LLM Top 10) và bảo mật API: từ chèn chữ Nga Homoglyph, Prompt Injection cả tiếng Anh lẫn tiếng Việt, tuồn mật khẩu qua thẻ ảnh Markdown, SQL Injection, cho đến spam đăng nhập sai bị Redis Auto-Ban IP. Cả 12/12 ca đều đạt 100% trên Server GPU!

---

## Slide 25: 3 Kịch bản kiểm thử Phân tán

Ngoài kiểm thử bảo mật, nhóm có script distributed_test.py chạy 3 bài kiểm thử phân tán tự động ngay trên server thật: Test 1 chứng minh Nginx chia tải đều 50/50 giữa 2 Gateway; Test 2 chứng minh đổi luật ở 1 node là cả cụm nhảy lên v2 ngay nhờ Redis Pub/Sub; Test 3 chứng minh luồng bất đồng bộ RabbitMQ + GPU RTX 5090 chạy xong chỉ mất 895 mili-giây.

---

## Slide 26: Kịch bản End-to-End trên máy ảo Windows

Đây là kịch bản demo 'ăn tiền' nhất trước hội đồng: đi đủ 5 bước từ lúc nhân viên mở Notepad copy mật khẩu, Agent PowerShell trên Windows bắt trong 300 mili-giây, gọi lên server nhận BLOCK rồi xóa sạch Clipboard, cho tới lúc cảnh báo hiện lên Popup Forensics 4 bước trên màn hình của Admin.

---

## Slide 27: Ma trận Kiểm thử Chịu lỗi (Chaos Testing)

Trong DevOps/SRE, hệ thống chạy tốt lúc bình thường chưa nói lên điều gì — quan trọng là lúc có sự cố nó ứng xử thế nào. Nhóm đã test đủ 5 kịch bản 'cố tình phá': tắt nóng 1 Gateway, tắt Worker giữa chừng, tắt GPU, xóa bảng DB để test khôi phục RTO, và test khóa an toàn Ansible. Tất cả đều vượt qua đúng thiết kế!

---

## Slide 28: Kiểm thử Shift-Left & Giải thích 3 mốc độ trễ

Slide này đặc biệt quan trọng để cả nhóm không bị thầy vặn khi nhìn vào ảnh kết quả ở các slide sau: nhớ giải thích rõ 3 con số — 43 đến 53ms là đường Sync thường, 895ms là GPU nóng, còn 13 giây là Cold-Start nạp model từ ổ cứng lên VRAM lần đầu tiên do ta bật KEEP_ALIVE=10m để nhường GPU cho nhóm khác!

---

## Slide 29: Demo 1 — Login RBAC & Tổng quan SOC

Đây là giao diện Web Console viết bằng React 18 + Ant Design v5 đang chạy trên Server GPU. Bên trái có 3 nút tài khoản demo nhanh theo 3 vai trò RBAC. Vào trong sẽ thấy ngay cụm 4 nodes đang sống, tỷ lệ chặn và các biểu đồ thời gian thực.

---

## Slide 30: Demo 2 — Live 3-Tier & Popup Forensics

Bên trái là màn hình test trực tiếp: dán đoạn hợp đồng M&A vào là Tầng 1.5 ML chấm 79/100 chỉ trong 6.4 mili-giây. Bên phải là Popup điều tra 4 bước giúp chuyên viên SOC xem đầy đủ nguồn, đích, đường dẫn bằng chứng MinIO và bấm duyệt xử lý.

---

## Slide 31: Demo 3 — Windows VM Agent & Endpoint Fleet

Đây là bằng chứng sống động nhất khi demo cho thầy: trên máy ảo Windows (bên trái), vừa copy token định dán lên ChatGPT là Agent xóa sạch Clipboard luôn. Còn bên phải là màn hình quản trị tập trung 6 máy trạm mô phỏng đa hệ điều hành Windows và Linux.

---

## Slide 32: Demo 4 — Cân bằng tải 50/50 & Luật động

Nhìn hình bên trái: bắn 24 yêu cầu song song qua Nginx Load Balancer thì dlp-gw-1 nhận đúng 12 cái (50%), dlp-gw-2 nhận đúng 12 cái (50%), thành công 100%! Chú ý con số 13,291ms ở dòng CCCD là do Cold-Start nạp model lần đầu lên VRAM sau khi xả bộ nhớ — các lượt nóng sau chỉ còn ~895ms.

---

## Slide 33: SRE Blameless Post-Mortem sự cố 504

Đây là câu chuyện thật 100% nhóm vừa gặp ngay trên server. Khi trình bày môn DevOps (Chủ đề SRE có yêu cầu làm Post-Mortem), kể lại đúng quy trình khoanh vùng bằng docker stats, phát hiện lỗi Erlang ulimit 1 triệu file descriptor và lỗi Nginx Stale DNS Cache sẽ ăn điểm tuyệt đối!

---

## Slide 34: Bản đồ Codebase

Mọi người chụp lại hoặc lưu slide này: hôm bảo vệ thầy bảo mở cấu hình Nginx, Prometheus, Loki, CI/CD hay Ansible là biết ngay nằm ở thư mục nào để mở lên giải thích.

---

## Slide 35: Phân công 5 thành viên & Quy trình Git PR

Mình đã viết sẵn 4 file Word hướng dẫn chi tiết từng bước (8–10 trang mỗi file) để 4 bạn tự tay dựng lại trên máy ảo Ubuntu VMware của riêng mình mà không cần đụng vào server chính. Làm xong mọi người tạo nhánh Git riêng, mở Pull Request để có lịch sử commit cá nhân rõ ràng khi thầy kiểm tra!

---

## Slide 36: Hạn chế PoC → Production & Tổng kết

Slide cuối cùng là vũ khí giúp cả nhóm không bị thầy 'sấy': mình chủ động chỉ ra 6 điểm yếu của mô hình PoC trên 1 máy chủ và nêu sẵn phương án nâng cấp lên Production. Như vậy thầy sẽ thấy cả nhóm hiểu cực sâu bản chất kỹ thuật chứ không chỉ làm cho chạy. Bây giờ 4 bạn có câu hỏi gì cứ hỏi luôn để mình giải đáp nhé!
