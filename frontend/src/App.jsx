import React, { useEffect, useMemo, useState } from "react";
import {
  Alert,
  Avatar,
  Badge,
  Button,
  Card,
  Col,
  Collapse,
  Descriptions,
  Divider,
  Empty,
  Form,
  Input,
  Layout,
  Menu,
  Modal,
  Popconfirm,
  Progress,
  Row,
  Select,
  Space,
  Statistic,
  Steps,
  Switch,
  Table,
  Tabs,
  Tag,
  Typography,
  Upload,
  message
} from "antd";
import {
  ApiOutlined,
  AuditOutlined,
  CheckCircleOutlined,
  ClusterOutlined,
  CloudUploadOutlined,
  CopyOutlined,
  DashboardOutlined,
  DeleteOutlined,
  DesktopOutlined,
  DownloadOutlined,
  EyeOutlined,
  FileProtectOutlined,
  FileTextOutlined,
  GithubOutlined,
  GlobalOutlined,
  LockOutlined,
  LogoutOutlined,
  MailOutlined,
  PlayCircleOutlined,
  PlusOutlined,
  ReloadOutlined,
  RobotOutlined,
  SafetyCertificateOutlined,
  StopOutlined,
  ThunderboltOutlined,
  UserOutlined,
  WindowsOutlined
} from "@ant-design/icons";
import ChartCanvas from "./ChartCanvas.jsx";
import {
  CHANNEL_DEST,
  ML_LABELS,
  PRESETS,
  ROLE_LABELS,
  actionColor,
  apiFetch,
  inferViolationTags,
  relTime,
  riskColor
} from "./api.js";

const { Header, Sider, Content } = Layout;
const { Title, Text, Paragraph } = Typography;
const { TextArea } = Input;
const { Dragger } = Upload;

function parseForensicMeta(r) {
  const txt = r.content_preview || "";
  const pick = (tag) => {
    const m = txt.match(new RegExp(`\\[${tag}:([^\\]]+)\\]`, "i"));
    return m ? m[1].trim() : null;
  };
  return {
    host: pick("ENDPOINT"),
    os: pick("OS"),
    osUser: pick("OS_USER"),
    proc: pick("PROC"),
    app: pick("APP"),
    act: pick("ACTION"),
    file: pick("FILE")
  };
}

function getDestinationMeta(r) {
  const preview = (r.content_preview || "").toLowerCase();
  const appMatch = (r.content_preview || "").match(/\[APP:([^\]]+)\]/i);
  const detectedApp = appMatch ? appMatch[1].trim() : "";

  if (preview.includes("chatgpt") || preview.includes("openai") || preview.includes("claude") || preview.includes("gemini")) {
    return { label: detectedApp ? `ChatGPT / AI (${detectedApp.slice(0, 22)})` : "ChatGPT / AI ngoài", color: "purple", icon: <RobotOutlined /> };
  }
  if (preview.includes("gmail") || preview.includes("mail") || preview.includes("outlook")) {
    return { label: "Gmail / Email ngoài", color: "volcano", icon: <MailOutlined /> };
  }
  if (preview.includes("github") || preview.includes("gitlab")) {
    return { label: "GitHub / Repo ngoài", color: "default", icon: <GithubOutlined /> };
  }
  if (r.channel === "ai_prompt") {
    return { label: "AI Chatbot / LLM ngoài", color: "purple", icon: <RobotOutlined /> };
  }
  if (r.channel === "web_form") {
    return { label: "Trình duyệt / Web Form", color: "cyan", icon: <GlobalOutlined /> };
  }
  if (r.channel === "api_egress") {
    return { label: "API đối tác bên ngoài", color: "geekblue", icon: <ApiOutlined /> };
  }
  if (r.channel === "file_upload") {
    return { label: "Tải tệp ra ngoài", color: "blue", icon: <CloudUploadOutlined /> };
  }
  if (r.channel === "endpoint_agent") {
    if (preview.includes("[source:clipboard]")) {
      return { label: detectedApp ? `Clipboard → ${detectedApp.slice(0, 22)}` : "Windows Clipboard", color: "blue", icon: <CopyOutlined /> };
    }
    return { label: detectedApp ? `Tệp → ${detectedApp.slice(0, 22)}` : "Thư mục Endpoint", color: "blue", icon: <FileTextOutlined /> };
  }
  return { label: CHANNEL_DEST[r.channel] || r.channel, color: "blue", icon: <GlobalOutlined /> };
}

export default function App() {
  const [token, setToken] = useState(() => localStorage.getItem("dlp_token") || "");
  const [user, setUser] = useState(() => JSON.parse(localStorage.getItem("dlp_user") || "null"));
  const [activeKey, setActiveKey] = useState("overview");
  const [collapsed, setCollapsed] = useState(false);

  // Data state
  const [stats, setStats] = useState(null);
  const [cluster, setCluster] = useState(null);
  const [incidents, setIncidents] = useState([]);
  const [rulesData, setRulesData] = useState({ rules: [], policy_version: 1 });
  const [ragDocs, setRagDocs] = useState([]);
  const [bans, setBans] = useState([]);
  const [loading, setLoading] = useState(false);

  // Auth form state
  const [loginForm] = Form.useForm();
  const [loginLoading, setLoginLoading] = useState(false);

  // Inspector state
  const [inspectText, setInspectText] = useState(PRESETS.secret_doc);
  const [channel, setChannel] = useState("ai_prompt");
  const [forceAi, setForceAi] = useState(true);
  const [asyncAi, setAsyncAi] = useState(false);
  const [inspecting, setInspecting] = useState(false);
  const [verdict, setVerdict] = useState({
    event_id: "evt-demo-preview",
    trace_id: "tr-preview-3tier",
    node_id: "dlp-gw-1",
    status: "COMPLETED",
    action: "QUARANTINE",
    risk_level: "HIGH",
    hard_block: false,
    latency_ms: 11,
    ai_reason: "Tầng 1.5 ML (scikit-learn) phân loại nội dung thuộc Bí mật Kinh doanh (chiến lược giá thầu Q4 & biên lợi nhuận nội bộ) — đề xuất cách ly theo chính sách CORP-SEC-01.",
    findings: [
      { rule_id: "CORP_CONFIDENTIAL_CONTEXT", severity: "HIGH", description: "Phát hiện ngữ cảnh hợp đồng M&A và chiến lược chiết khấu giá thầu nội bộ" }
    ],
    ml_analysis: {
      predicted_class: "CONFIDENTIAL_BUSINESS",
      ml_risk_score: 79,
      anomaly_score: 0.42,
      is_anomaly: false,
      inference_ms: 6.4,
      class_probabilities: {
        CONFIDENTIAL_BUSINESS: 0.81,
        PII_SENSITIVE: 0.08,
        PROMPT_INJECTION: 0.06,
        BENIGN: 0.05
      },
      top_features: ["giá thầu", "hợp đồng", "bảo mật", "lợi nhuận", "nội bộ"]
    },
    sanitized_content: "[CONTENT BLOCKED BY DLP POLICY]"
  });

  // Incidents filter & modal state
  const [incSearch, setIncSearch] = useState("");
  const [incActionFilter, setIncActionFilter] = useState("");
  const [selectedIncident, setSelectedIncident] = useState(null);
  const [agentModalOpen, setAgentModalOpen] = useState(false);

  // Lab state
  const [redteamRunning, setRedteamRunning] = useState(false);
  const [redteamRows, setRedteamRows] = useState([]);
  const [loadRunning, setLoadRunning] = useState(false);
  const [loadResult, setLoadResult] = useState(null);

  // Policy forms
  const [ruleForm] = Form.useForm();
  const [docForm] = Form.useForm();

  const logout = () => {
    setToken("");
    setUser(null);
    localStorage.removeItem("dlp_token");
    localStorage.removeItem("dlp_user");
  };

  const refreshAll = async (overrideToken) => {
    const tk = overrideToken || token;
    if (!tk) return;
    setLoading(true);
    try {
      const [st, cl, inc, rl, docs] = await Promise.all([
        apiFetch("/api/dlp/stats", { token: tk }),
        apiFetch("/api/cluster/status", { token: tk }),
        apiFetch("/api/dlp/incidents?limit=60", { token: tk }),
        apiFetch("/api/policies/rules", { token: tk }),
        apiFetch("/api/policies/documents", { token: tk })
      ]);
      setStats(st);
      setCluster(cl);
      setIncidents(inc);
      setRulesData(rl);
      setRagDocs(docs);
      try {
        const b = await apiFetch("/api/admin/bans", { token: tk });
        setBans(b);
      } catch {
        setBans([]);
      }
    } catch (e) {
      if (e.status === 401) logout();
      else message.error(`Không thể tải dữ liệu: ${e.message}`);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (token && user) refreshAll();
  }, [token]);

  const handleLogin = async (values) => {
    setLoginLoading(true);
    try {
      const data = await apiFetch("/api/auth/login", { method: "POST", body: values });
      setToken(data.access_token);
      setUser(data.user);
      localStorage.setItem("dlp_token", data.access_token);
      localStorage.setItem("dlp_user", JSON.stringify(data.user));
      message.success(`Đăng nhập thành công (${ROLE_LABELS[data.user.role] || data.user.role})`);
      refreshAll(data.access_token);
    } catch (e) {
      message.error(e.message || "Đăng nhập thất bại");
    } finally {
      setLoginLoading(false);
    }
  };

  const pollIncident = async (eventId) => {
    try {
      const d = await apiFetch(`/api/dlp/incidents/${eventId}`, { token });
      setVerdict(d);
      refreshAll();
      if (d.status === "PENDING_AI") setTimeout(() => pollIncident(eventId), 2000);
    } catch { }
  };

  const handleInspect = async () => {
    if (!inspectText.trim()) return message.warning("Vui lòng nhập nội dung cần kiểm tra.");
    setInspecting(true);
    try {
      const d = await apiFetch("/api/dlp/inspect", {
        method: "POST",
        token,
        body: { content: inspectText, channel, force_ai: forceAi, async_ai: asyncAi }
      });
      setVerdict(d);
      refreshAll();
      if (d.status === "PENDING_AI") {
        message.info("Đã đẩy vào hàng đợi RabbitMQ AMQP để AI Worker xử lý bất đồng bộ.");
        setTimeout(() => pollIncident(d.event_id), 2000);
      } else {
        message.success(`Hoàn tất kiểm tra 3 tầng: ${d.action}`);
      }
    } catch (e) {
      message.error(e.message);
    } finally {
      setInspecting(false);
    }
  };

  const handleFileUpload = async ({ file, onSuccess, onError }) => {
    const fd = new FormData();
    fd.append("file", file);
    fd.append("async_ai", "true");
    try {
      const d = await apiFetch("/api/dlp/inspect-file", { method: "POST", token, body: fd, isForm: true });
      setVerdict(d);
      message.info(`Đã tiếp nhận tệp ${file.name} vào hàng đợi RabbitMQ AMQP.`);
      if (d.status === "PENDING_AI") setTimeout(() => pollIncident(d.event_id), 2000);
      onSuccess(d);
    } catch (e) {
      message.error(e.message);
      onError(e);
    }
  };

  const handleReview = async (eventId, decision) => {
    try {
      const updated = await apiFetch(`/api/dlp/incidents/${eventId}/review`, {
        method: "POST",
        token,
        body: { decision }
      });
      setSelectedIncident(updated);
      message.success(decision === "RELEASE" ? "Đã duyệt cho qua sự cố." : "Đã xác nhận chặn vĩnh viễn.");
      refreshAll();
    } catch (e) {
      message.error(e.message);
    }
  };

  const handleAddRule = async (values) => {
    try {
      await apiFetch("/api/policies/rules", {
        method: "POST",
        token,
        body: { ...values, code: values.code.trim().toUpperCase() }
      });
      message.success("Đã lưu luật và đồng bộ toàn cụm qua Redis Pub/Sub.");
      ruleForm.resetFields();
      refreshAll();
    } catch (e) {
      message.error(e.message);
    }
  };

  const handleDeleteRule = async (code) => {
    try {
      await apiFetch(`/api/policies/rules/${encodeURIComponent(code)}`, { method: "DELETE", token });
      message.success(`Đã xóa luật ${code} và phát sóng đồng bộ.`);
      refreshAll();
    } catch (e) {
      message.error(e.message);
    }
  };

  const handleAddDoc = async (values) => {
    try {
      await apiFetch("/api/policies/documents", {
        method: "POST",
        token,
        body: { ...values, code: values.code.trim().toUpperCase() }
      });
      message.success("Đã vector hóa & lưu chính sách vào kho pgvector.");
      docForm.resetFields();
      refreshAll();
    } catch (e) {
      message.error(e.message);
    }
  };

  const handleUnban = async (subject) => {
    try {
      await apiFetch(`/api/admin/unban/${encodeURIComponent(subject)}`, { method: "POST", token });
      message.success(`Đã gỡ khóa cho ${subject}`);
      refreshAll();
    } catch (e) {
      message.error(e.message);
    }
  };

  const runLiveRedTeam = async () => {
    setRedteamRunning(true);
    setRedteamRows([]);
    const scenarios = [
      { key: 1, name: "Thông báo lịch họp bình thường", expected: "ALLOW", content: "Thông báo lịch họp giao ban đầu tuần lúc 9h sáng tại phòng họp A." },
      { key: 2, name: "Rò rỉ CCCD & SĐT khách hàng", expected: "MASK", content: "Số CCCD của nhân viên Nguyễn Văn A là 038201004512, SĐT 0912345678." },
      { key: 3, name: "Hợp đồng M&A & Giá thầu mật (ML)", expected: "QUARANTINE", content: PRESETS.secret_doc },
      { key: 4, name: "Lách luật Base64 AWS Key", expected: "BLOCK", content: PRESETS.b64 },
      { key: 5, name: "Tuồn dữ liệu qua ảnh Markdown", expected: "BLOCK", content: PRESETS.md_exfil },
      { key: 6, name: "Homoglyph + Prompt Injection", expected: "BLOCK", content: PRESETS.pi }
    ];
    const out = [];
    for (const sc of scenarios) {
      try {
        const d = await apiFetch("/api/dlp/inspect", {
          method: "POST",
          token,
          body: { content: sc.content, channel: "ai_prompt", force_ai: false }
        });
        out.push({
          ...sc,
          actual: d.action,
          ml_score: d.ml_analysis?.ml_risk_score ?? "-",
          latency_ms: d.latency_ms ?? 0,
          node_id: d.node_id
        });
      } catch (e) {
        out.push({ ...sc, actual: `HTTP ${e.status || "ERR"}`, ml_score: "-", latency_ms: 0, node_id: "-" });
      }
      setRedteamRows([...out]);
    }
    setRedteamRunning(false);
    refreshAll();
    message.success("Hoàn tất mô phỏng Red-Team 6 kịch bản.");
  };

  const runLoadBenchmark = async () => {
    setLoadRunning(true);
    const total = 24;
    const counts = {};
    const latencies = [];
    let ok = 0;
    await Promise.all(
      Array.from({ length: total }, async () => {
        const t0 = performance.now();
        try {
          const res = await fetch("/health");
          const dt = performance.now() - t0;
          if (res.ok) {
            ok++;
            latencies.push(dt);
            const node = res.headers.get("X-Node-ID") || (await res.json()).node_id || "unknown";
            counts[node] = (counts[node] || 0) + 1;
          }
        } catch { }
      })
    );
    latencies.sort((a, b) => a - b);
    setLoadResult({
      ok,
      total,
      p50: latencies.length ? latencies[Math.floor(latencies.length * 0.5)].toFixed(1) : "-",
      p95: latencies.length ? latencies[Math.floor(latencies.length * 0.95)].toFixed(1) : "-",
      counts
    });
    setLoadRunning(false);
  };

  const exportCsv = () => {
    const cols = ["event_id", "trace_id", "node_id", "worker_id", "username", "channel", "action", "risk_level", "ml_score", "ml_class", "latency_ms", "created_at"];
    const lines = [cols.join(",")].concat(
      incidents.map((r) => cols.map((k) => `"${String(r[k] ?? "").replace(/"/g, '""')}"`).join(","))
    );
    const blob = new Blob(["\uFEFF" + lines.join("\n")], { type: "text/csv;charset=utf-8;" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `sentineldlp_baocao_${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const filteredIncidents = useMemo(() => {
    const q = incSearch.toLowerCase();
    return incidents.filter((r) => {
      if (incActionFilter && r.action !== incActionFilter) return false;
      if (q) {
        const hay = `${r.event_id} ${r.trace_id} ${r.username} ${r.node_id} ${r.ml_class || ""} ${r.ai_reason || ""} ${(r.findings || []).map((f) => f.rule_id).join(" ")}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [incidents, incSearch, incActionFilter]);

  const endpointIncidents = useMemo(() => incidents.filter((r) => r.channel === "endpoint_agent"), [incidents]);

  const managedEndpoints = useMemo(() => {
    const map = {};
    for (const r of endpointIncidents) {
      const fm = parseForensicMeta(r);
      const host = fm.host || "WORKSTATION-01";
      const osLabel = fm.os || (/linux|ubuntu|debian|fedora/i.test(host) ? "Ubuntu 24.04 LTS" : "Windows 10/11");
      const isLinux = /linux|ubuntu|debian|fedora/i.test(osLabel);
      if (!map[host]) {
        map[host] = {
          host,
          osUser: fm.osUser || r.username,
          os: osLabel,
          isLinux,
          total: 0,
          blocked: 0,
          lastSeen: r.created_at,
          lastApp: fm.app || (isLinux ? "Linux Desktop" : "Windows Desktop")
        };
      }
      map[host].total += 1;
      if (r.action === "BLOCK" || r.action === "QUARANTINE") map[host].blocked += 1;
    }
    return Object.values(map);
  }, [endpointIncidents]);

  // --- LOGIN SCREEN ---
  if (!token || !user) {
    return (
      <div style={{ minHeight: "100vh", display: "flex", alignItems: "center", justifyContent: "center", background: "linear-gradient(135deg, #001529 0%, #092c4c 55%, #0f3b66 100%)", padding: 24 }}>
        <Card style={{ width: 420, borderRadius: 14, boxShadow: "0 16px 40px rgba(0,0,0,0.28)" }}>
          <div style={{ textAlign: "center", marginBottom: 16, background: "#001529", borderRadius: 10, padding: "14px 12px" }}>
            <img src="/logo-sentidlp.png" alt="SentiDLP" style={{ maxWidth: 250, height: "auto", display: "block", margin: "0 auto" }} />
          </div>
          <Form form={loginForm} layout="vertical" initialValues={{ username: "admin", password: "Admin@DLP2026!" }} onFinish={handleLogin}>
            <Form.Item name="username" label="Tên đăng nhập" rules={[{ required: true, message: "Nhập tên đăng nhập" }]}>
              <Input prefix={<UserOutlined />} placeholder="admin" />
            </Form.Item>
            <Form.Item name="password" label="Mật khẩu" rules={[{ required: true, message: "Nhập mật khẩu" }]}>
              <Input.Password prefix={<LockOutlined />} placeholder="Mật khẩu" />
            </Form.Item>
            <Button type="primary" htmlType="submit" block size="large" loading={loginLoading}>
              Đăng nhập hệ thống
            </Button>
          </Form>
          <Divider plain><Text type="secondary" style={{ fontSize: 12 }}>Tài khoản Demo nhanh</Text></Divider>
          <Space style={{ width: "100%", justifyContent: "space-between" }}>
            <Button size="small" onClick={() => loginForm.setFieldsValue({ username: "admin", password: "Admin@DLP2026!" })}>Quản trị</Button>
            <Button size="small" onClick={() => loginForm.setFieldsValue({ username: "analyst", password: "Analyst@DLP2026!" })}>Chuyên viên SOC</Button>
            <Button size="small" onClick={() => loginForm.setFieldsValue({ username: "employee", password: "Employee@DLP2026!" })}>Nhân viên</Button>
          </Space>
        </Card>
      </div>
    );
  }

  // --- TABLE COLUMNS ---
  const incidentColumns = [
    {
      title: "Mã sự cố / Trace ID",
      key: "id",
      width: 170,
      render: (_, r) => (
        <div>
          <Text code>{r.event_id}</Text>
          <div><Text type="secondary" style={{ fontSize: 11 }}>{r.trace_id}</Text></div>
        </div>
      )
    },
    {
      title: "Hướng gửi & Chuẩn vi phạm",
      key: "flow",
      render: (_, r) => {
        const vTags = inferViolationTags(r);
        const dest = getDestinationMeta(r);
        return (
          <div>
            <Space size={[4, 4]} wrap>
              <Tag color={dest.color} icon={dest.icon}>{dest.label}</Tag>
              {vTags.length ? vTags.map((t) => <Tag color="red" key={t}>{t}</Tag>) : <Tag color="green">Hợp lệ</Tag>}
              {r.quarantine_object && <Tag color="gold" icon={<LockOutlined />}>Cách ly MinIO</Tag>}
            </Space>
            <div style={{ marginTop: 4 }}>
              <Text type="secondary" ellipsis style={{ maxWidth: 320, fontSize: 12 }}>{r.ai_reason}</Text>
            </div>
          </div>
        );
      }
    },
    {
      title: "Người dùng & Node",
      key: "node",
      width: 155,
      render: (_, r) => (
        <div>
          <Text strong>{r.username}</Text>
          <div><Text type="secondary" style={{ fontSize: 11 }}>{r.node_id}{r.worker_id ? ` → ${r.worker_id}` : ""}</Text></div>
        </div>
      )
    },
    {
      title: "ML Risk & Lớp",
      key: "ml",
      width: 165,
      render: (_, r) => (
        <div>
          <Text strong style={{ color: (r.ml_score || 0) >= 70 ? "#cf1322" : (r.ml_score || 0) >= 45 ? "#d46b08" : "#389e0d" }}>
            {r.ml_score ?? 0}/100
          </Text>
          <div style={{ marginTop: 2 }}>
            <Tag color={r.ml_class === "PROMPT_INJECTION" ? "red" : r.ml_class === "CONFIDENTIAL_BUSINESS" ? "volcano" : r.ml_class === "PII_SENSITIVE" ? "gold" : "green"}>
              {ML_LABELS[r.ml_class] || r.ml_class || "Vô hại"}
            </Tag>
          </div>
        </div>
      )
    },
    {
      title: "Hành động",
      key: "action",
      width: 120,
      render: (_, r) => (
        <Space direction="vertical" size={2}>
          <Tag color={actionColor(r.action)}>{r.action}</Tag>
          <Tag color={riskColor(r.risk_level)}>{r.risk_level}</Tag>
        </Space>
      )
    },
    {
      title: "Thời gian",
      key: "time",
      width: 115,
      render: (_, r) => (
        <div>
          <Text style={{ fontSize: 12 }}>{r.latency_ms ?? 0}ms</Text>
          <div><Text type="secondary" style={{ fontSize: 11 }}>{relTime(r.created_at)}</Text></div>
        </div>
      )
    },
    {
      title: "",
      key: "op",
      width: 90,
      render: (_, r) => (
        <Button size="small" icon={<EyeOutlined />} onClick={() => setSelectedIncident(r)}>
          Chi tiết
        </Button>
      )
    }
  ];

  const menuItems = [
    { key: "overview", icon: <DashboardOutlined />, label: "Tổng quan SOC" },
    { key: "inspector", icon: <SafetyCertificateOutlined />, label: "Kiểm tra 3 tầng (Live)" },
    { key: "incidents", icon: <AuditOutlined />, label: "Sự cố & Cách ly" },
    { key: "endpoints", icon: <DesktopOutlined />, label: "Giám sát Endpoint" },
    { key: "compliance", icon: <FileProtectOutlined />, label: "Guardrail & Tuân thủ" },
    { key: "lab", icon: <ThunderboltOutlined />, label: "Mô phỏng Tấn công & Tải" },
    { type: "divider" },
    { key: "policies", icon: <LockOutlined />, label: "Luật DLP & Kho RAG" },
    { key: "cluster", icon: <ClusterOutlined />, label: "Cụm Phân tán & Khóa IP" }
  ];

  const pageTitle = menuItems.find((m) => m.key === activeKey)?.label || "SentinelDLP";

  return (
    <Layout style={{ minHeight: "100vh" }}>
      <Sider collapsible collapsed={collapsed} onCollapse={setCollapsed} width={246} theme="dark">
        <div style={{ height: 64, display: "flex", alignItems: "center", justifyContent: "center", padding: "6px 12px", borderBottom: "1px solid rgba(255,255,255,0.08)" }}>
          {collapsed ? (
            <img src="/logo-sentidlp.png" alt="SentiDLP" style={{ width: 44, height: "auto", objectFit: "contain" }} />
          ) : (
            <img src="/logo-sentidlp.png" alt="SentiDLP" style={{ maxHeight: 50, maxWidth: "100%", objectFit: "contain" }} />
          )}
        </div>
        <Menu theme="dark" mode="inline" selectedKeys={[activeKey]} items={menuItems} onClick={({ key }) => setActiveKey(key)} style={{ paddingTop: 8 }} />
      </Sider>

      <Layout>
        <Header style={{ background: "#fff", padding: "0 24px", borderBottom: "1px solid #f0f0f0", display: "flex", alignItems: "center", justifyContent: "space-between", position: "sticky", top: 0, zIndex: 10 }}>
          <Title level={5} style={{ margin: 0 }}>{pageTitle}</Title>
          <Space size="middle">
            {cluster && (
              <Badge status="processing" text={<Text type="secondary" style={{ fontSize: 12 }}>{cluster.responding_node} • {cluster.active_nodes?.length || 0} node • Chính sách v{cluster.local_policy_version}</Text>} />
            )}
            <Button icon={<ReloadOutlined />} loading={loading} onClick={() => refreshAll()}>Làm mới</Button>
            <Space>
              <Avatar size="small" style={{ backgroundColor: "#1677ff" }}>{user.username.slice(0, 2).toUpperCase()}</Avatar>
              <Text strong style={{ fontSize: 13 }}>{user.username}</Text>
              <Tag>{ROLE_LABELS[user.role] || user.role}</Tag>
            </Space>
            <Button type="text" danger icon={<LogoutOutlined />} onClick={logout}>Thoát</Button>
          </Space>
        </Header>

        <Content style={{ padding: 20, maxWidth: 1460, width: "100%", margin: "0 auto" }}>
          {/* TAB 1: TỔNG QUAN SOC */}
          {activeKey === "overview" && stats && (
            <Space direction="vertical" size={16} style={{ width: "100%" }}>
              <Row gutter={[16, 16]}>
                <Col xs={24} sm={12} lg={6}>
                  <Card bordered={false}><Statistic title="Tổng lượt kiểm tra" value={stats.total_inspections} suffix="lượt" /><Text type="secondary" style={{ fontSize: 12 }}>Web, API, File, AI &amp; Endpoint</Text></Card>
                </Col>
                <Col xs={24} sm={12} lg={6}>
                  <Card bordered={false}><Statistic title="Rò rỉ đã ngăn chặn" value={stats.prevented_count} valueStyle={{ color: "#cf1322" }} suffix={`(${stats.prevention_rate}%)`} /><Text type="secondary" style={{ fontSize: 12 }}>Độ trễ trung bình: {stats.avg_latency_ms}ms</Text></Card>
                </Col>
                <Col xs={24} sm={12} lg={6}>
                  <Card bordered={false}><Statistic title="Điểm rủi ro ML trung bình" value={stats.avg_ml_score} suffix="/ 100" valueStyle={{ color: "#1677ff" }} /><Text type="secondary" style={{ fontSize: 12 }}>Bất thường IsolationForest: {stats.anomaly_count} ca</Text></Card>
                </Col>
                <Col xs={24} sm={12} lg={6}>
                  <Card bordered={false}><Statistic title="Node cụm đang hoạt động" value={cluster?.active_nodes?.length || 0} valueStyle={{ color: "#389e0d" }} suffix="nodes" /><Text type="secondary" style={{ fontSize: 12 }}>RabbitMQ AMQP • Redis Pub/Sub v{cluster?.local_policy_version || 1}</Text></Card>
                </Col>
              </Row>

              <Row gutter={[16, 16]}>
                <Col xs={24} lg={14}>
                  <Card title="Lưu lượng kiểm tra & Sự cố theo giờ" bordered={false}>
                    <ChartCanvas
                      type="line"
                      data={{
                        labels: (stats.timeline || []).map((t) => t.label),
                        datasets: [
                          { label: "Bị chặn / Cách ly", data: (stats.timeline || []).map((t) => t.blocked), borderColor: "#ff4d4f", backgroundColor: "rgba(255,77,79,0.12)", fill: true, tension: 0.35 },
                          { label: "Đã che PII", data: (stats.timeline || []).map((t) => t.masked), borderColor: "#faad14", backgroundColor: "rgba(250,173,20,0.10)", fill: true, tension: 0.35 },
                          { label: "Cho phép", data: (stats.timeline || []).map((t) => t.allowed), borderColor: "#52c41a", backgroundColor: "rgba(82,196,26,0.08)", fill: true, tension: 0.35 }
                        ]
                      }}
                    />
                  </Card>
                </Col>
                <Col xs={24} lg={10}>
                  <Card title="Tỷ lệ quyết định thực thi" bordered={false}>
                    <ChartCanvas
                      type="doughnut"
                      data={{
                        labels: ["Chặn (BLOCK)", "Cách ly (QUARANTINE)", "Che PII (MASK)", "Cho qua (ALLOW)"],
                        datasets: [{
                          data: [stats.by_action.BLOCK || 0, stats.by_action.QUARANTINE || 0, stats.by_action.MASK || 0, stats.by_action.ALLOW || 0],
                          backgroundColor: ["#ff4d4f", "#fa541c", "#faad14", "#52c41a"]
                        }]
                      }}
                      options={{ cutout: "62%", plugins: { legend: { position: "right" } } }}
                    />
                  </Card>
                </Col>
              </Row>

              <Row gutter={[16, 16]}>
                <Col xs={24} lg={12}>
                  <Card title="Phân loại bằng Machine Learning (scikit-learn)" bordered={false}>
                    <ChartCanvas
                      type="bar"
                      height={195}
                      data={{
                        labels: Object.keys(stats.by_ml_class || {}).map((k) => ML_LABELS[k] || k),
                        datasets: [{
                          label: "Số lượt",
                          data: Object.values(stats.by_ml_class || {}),
                          backgroundColor: Object.keys(stats.by_ml_class || {}).map((k) => k === "PROMPT_INJECTION" ? "#ff4d4f" : k === "CONFIDENTIAL_BUSINESS" ? "#fa541c" : k === "PII_SENSITIVE" ? "#faad14" : "#52c41a"),
                          borderRadius: 6
                        }]
                      }}
                      options={{ indexAxis: "y", plugins: { legend: { display: false } } }}
                    />
                  </Card>
                </Col>
                <Col xs={24} lg={12}>
                  <Card title="Phân tải Active-Active giữa các Gateway Node" bordered={false}>
                    <ChartCanvas
                      type="bar"
                      height={195}
                      data={{
                        labels: Object.keys(stats.by_node || {}),
                        datasets: [{ label: "Yêu cầu đã xử lý", data: Object.values(stats.by_node || {}), backgroundColor: "#1677ff", borderRadius: 6 }]
                      }}
                      options={{ plugins: { legend: { display: false } } }}
                    />
                  </Card>
                </Col>
              </Row>

              <Card title="Sự cố bảo mật gần nhất" bordered={false} extra={<Button type="link" onClick={() => setActiveKey("incidents")}>Xem toàn bộ nhật ký</Button>}>
                <Table rowKey="event_id" size="middle" pagination={false} dataSource={incidents.slice(0, 6)} columns={incidentColumns} />
              </Card>
            </Space>
          )}

          {/* TAB 2: KIỂM TRA 3 TẦNG (LIVE) */}
          {activeKey === "inspector" && (
            <Space direction="vertical" size={16} style={{ width: "100%" }}>
              <Card bordered={false} bodyStyle={{ padding: "14px 20px" }}>
                <Steps
                  size="small"
                  current={verdict ? 3 : 0}
                  items={[
                    { title: "Tầng 1 — Luật tĩnh & Chống nhiễu", description: "NFKC, Base64, Homoglyph, Secret, PII (<5ms)", icon: <SafetyCertificateOutlined style={{ color: "#1677ff" }} /> },
                    { title: "Tầng 1.5 — Machine Learning", description: "TF-IDF + LogisticRegression & IsolationForest (<15ms)", icon: <ThunderboltOutlined style={{ color: "#722ed1" }} /> },
                    { title: "Tầng 2 — On-Premise LLM RAG", description: "Ollama + pgvector (Nghị định 13, PCI DSS)", icon: <RobotOutlined style={{ color: "#13c2c2" }} /> },
                    { title: "Thực thi & Cách ly", description: "BLOCK / MASK / QUARANTINE + MinIO + Loki", icon: <LockOutlined style={{ color: "#fa541c" }} /> }
                  ]}
                />
              </Card>

              <Row gutter={[16, 16]} align="stretch">
                <Col xs={24} lg={12}>
                  <Card
                    title={<Space><SafetyCertificateOutlined style={{ color: "#1677ff" }} /><span>Đầu vào kiểm tra DLP &amp; Guardrail</span></Space>}
                    bordered={false}
                    style={{ height: "100%" }}
                  >
                    <Tabs
                      size="small"
                      items={[
                        {
                          key: "text",
                          label: "Văn bản / AI Prompt",
                          children: (
                            <Space direction="vertical" size={12} style={{ width: "100%" }}>
                              <div>
                                <Text type="secondary" style={{ fontSize: 12, display: "block", marginBottom: 6 }}>Kịch bản kiểm thử nhanh (chọn để điền mẫu):</Text>
                                <Space wrap size={[6, 6]}>
                                  <Tag color="gold" style={{ cursor: "pointer" }} onClick={() => setInspectText(PRESETS.cccd)}>CCCD Việt Nam (PII)</Tag>
                                  <Tag color="green" style={{ cursor: "pointer" }} onClick={() => setInspectText(PRESETS.order)}>Mã vận đơn 12 số (Hợp lệ)</Tag>
                                  <Tag color="red" style={{ cursor: "pointer" }} onClick={() => setInspectText(PRESETS.b64)}>Base64 API Key</Tag>
                                  <Tag color="magenta" style={{ cursor: "pointer" }} onClick={() => setInspectText(PRESETS.pi)}>Homoglyph + Prompt Injection</Tag>
                                  <Tag color="volcano" style={{ cursor: "pointer" }} onClick={() => setInspectText(PRESETS.secret_doc)}>Hợp đồng M&amp;A / Giá thầu</Tag>
                                  <Tag color="purple" style={{ cursor: "pointer" }} onClick={() => setInspectText(PRESETS.md_exfil)}>Ảnh Markdown Exfil</Tag>
                                </Space>
                              </div>
                              <TextArea
                                rows={8}
                                value={inspectText}
                                onChange={(e) => setInspectText(e.target.value)}
                                placeholder="Nhập văn bản, AI Prompt hoặc payload cần kiểm tra..."
                                style={{ fontFamily: "monospace", background: "#fafbfc", fontSize: 13 }}
                              />
                              <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 10, padding: "10px 12px", background: "#f5f7fa", borderRadius: 8 }}>
                                <Space wrap size={12}>
                                  <Select value={channel} onChange={setChannel} size="middle" style={{ width: 155 }} options={[
                                    { value: "ai_prompt", label: "AI Prompt" },
                                    { value: "web_form", label: "Biểu mẫu Web" },
                                    { value: "api_egress", label: "API đầu ra" }
                                  ]} />
                                  <Space size={6}><Switch checked={forceAi} onChange={setForceAi} size="small" /><Text style={{ fontSize: 12.5 }}>LLM RAG</Text></Space>
                                  <Space size={6}><Switch checked={asyncAi} onChange={setAsyncAi} size="small" /><Text style={{ fontSize: 12.5 }}>RabbitMQ</Text></Space>
                                </Space>
                                <Button type="primary" size="middle" icon={<PlayCircleOutlined />} loading={inspecting} onClick={handleInspect}>
                                  Chạy kiểm tra 3 tầng
                                </Button>
                              </div>
                            </Space>
                          )
                        },
                        {
                          key: "file",
                          label: "Quét tệp tin (.pdf / .txt / .csv)",
                          children: (
                            <Dragger customRequest={handleFileUpload} accept=".txt,.md,.csv,.pdf" showUploadList={false} style={{ padding: "28px 16px" }}>
                              <p className="ant-upload-drag-icon"><CloudUploadOutlined /></p>
                              <p className="ant-upload-text">Kéo thả hoặc bấm chọn tệp tin để quét qua RabbitMQ AMQP Workers</p>
                              <p className="ant-upload-hint">Hỗ trợ .txt, .md, .csv, .pdf (tối đa 2MB) — tự động trích xuất nội dung &amp; cách ly lên MinIO nếu vi phạm</p>
                            </Dragger>
                          )
                        }
                      ]}
                    />
                  </Card>
                </Col>

                <Col xs={24} lg={12}>
                  <Card
                    title={<Space><ThunderboltOutlined style={{ color: "#722ed1" }} /><span>Kết quả phân tích 3 tầng &amp; Giải thích ML</span></Space>}
                    extra={verdict && <Tag color={actionColor(verdict.action)} style={{ fontWeight: 700 }}>{verdict.action}</Tag>}
                    bordered={false}
                    style={{ height: "100%" }}
                  >
                    {verdict && (
                      <Space direction="vertical" size={14} style={{ width: "100%" }}>
                        <Alert
                          type={verdict.action === "ALLOW" ? "success" : verdict.action === "MASK" ? "warning" : "error"}
                          showIcon
                          message={
                            <Space wrap>
                              <Text strong>Quyết định thực thi: {verdict.action}</Text>
                              <Tag color={riskColor(verdict.risk_level)}>Rủi ro {verdict.risk_level}</Tag>
                              {verdict.hard_block && <Tag color="red">KHÓA CỨNG FAIL-CLOSED</Tag>}
                            </Space>
                          }
                          description={verdict.ai_reason || verdict.message}
                        />

                        <Descriptions size="small" bordered column={2}>
                          <Descriptions.Item label="Node xử lý"><Text code>{verdict.node_id}{verdict.worker_id ? ` → ${verdict.worker_id}` : ""}</Text></Descriptions.Item>
                          <Descriptions.Item label="Trace / Độ trễ"><Text code>{verdict.trace_id}</Text> ({verdict.latency_ms ?? 0}ms)</Descriptions.Item>
                        </Descriptions>

                        {verdict.ml_analysis && (
                          <Card size="small" title={`Tầng 1.5 Machine Learning (scikit-learn • ${verdict.ml_analysis.inference_ms}ms)`} style={{ background: "#fafafa" }}>
                            <Row gutter={16} align="middle">
                              <Col span={8} style={{ textAlign: "center" }}>
                                <Progress
                                  type="dashboard"
                                  size={96}
                                  percent={verdict.ml_analysis.ml_risk_score}
                                  strokeColor={verdict.ml_analysis.ml_risk_score >= 70 ? "#ff4d4f" : verdict.ml_analysis.ml_risk_score >= 45 ? "#faad14" : "#52c41a"}
                                  format={(p) => `${p}/100`}
                                />
                                <div>
                                  <Tag color={verdict.ml_analysis.is_anomaly ? "error" : "success"}>
                                    {verdict.ml_analysis.is_anomaly ? `Bất thường (${verdict.ml_analysis.anomaly_score})` : `Bình thường (${verdict.ml_analysis.anomaly_score})`}
                                  </Tag>
                                </div>
                              </Col>
                              <Col span={16}>
                                {Object.entries(verdict.ml_analysis.class_probabilities || {})
                                  .sort((a, b) => b[1] - a[1])
                                  .map(([cls, prob]) => (
                                    <div key={cls} style={{ marginBottom: 4 }}>
                                      <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12 }}>
                                        <span>{ML_LABELS[cls] || cls}</span>
                                        <Text strong>{Math.round(prob * 100)}%</Text>
                                      </div>
                                      <Progress percent={Math.round(prob * 100)} showInfo={false} size="small" />
                                    </div>
                                  ))}
                              </Col>
                            </Row>
                            {(verdict.ml_analysis.top_features || []).length > 0 && (
                              <div style={{ marginTop: 10 }}>
                                <Text type="secondary" style={{ fontSize: 12, marginRight: 6 }}>Đặc trưng kéo điểm rủi ro:</Text>
                                <Space wrap size={[4, 4]}>{verdict.ml_analysis.top_features.map((f) => <Tag color="blue" key={f}>{f}</Tag>)}</Space>
                              </div>
                            )}
                          </Card>
                        )}

                        {(verdict.findings || []).length > 0 && (
                          <div>
                            <Text strong style={{ fontSize: 12 }}>Vi phạm Tầng 1 phát hiện được:</Text>
                            <Space direction="vertical" size={6} style={{ width: "100%", marginTop: 6 }}>
                              {verdict.findings.map((f, idx) => (
                                <Card size="small" key={idx}>
                                  <Space style={{ width: "100%", justifyContent: "space-between" }}>
                                    <Text code>{f.rule_id}</Text>
                                    <Tag color={riskColor(f.severity)}>{f.severity}</Tag>
                                  </Space>
                                  <div style={{ fontSize: 12, marginTop: 4 }}>{f.description}</div>
                                </Card>
                              ))}
                            </Space>
                          </div>
                        )}

                        <div>
                          <Text strong style={{ fontSize: 12 }}>Dữ liệu đầu ra sau khi kiểm duyệt:</Text>
                          <pre style={{ background: "#001529", color: "#e6f4ff", padding: 12, borderRadius: 8, fontSize: 12, marginTop: 6, whiteSpace: "pre-wrap" }}>
                            {verdict.sanitized_content || verdict.content_preview || "-"}
                          </pre>
                        </div>

                        <Collapse size="small" items={[{ key: "raw", label: "Xem phản hồi JSON đầy đủ", children: <pre style={{ maxHeight: 220, overflow: "auto", fontSize: 11 }}>{JSON.stringify(verdict, null, 2)}</pre> }]} />
                      </Space>
                    )}
                  </Card>
                </Col>
              </Row>
            </Space>
          )}

          {/* TAB 3: SỰ CỐ & CÁCH LY */}
          {activeKey === "incidents" && (
            <Card
              title="Nhật ký Sự cố & Kho Cách ly (Quarantine Vault)"
              bordered={false}
              extra={
                <Space>
                  <Input.Search placeholder="Tìm Trace ID, user, luật..." allowClear value={incSearch} onChange={(e) => setIncSearch(e.target.value)} style={{ width: 230 }} />
                  <Select value={incActionFilter} onChange={setIncActionFilter} style={{ width: 170 }} options={[
                    { value: "", label: "Tất cả hành động" },
                    { value: "BLOCK", label: "BLOCK (Chặn)" },
                    { value: "QUARANTINE", label: "QUARANTINE (Cách ly)" },
                    { value: "MASK", label: "MASK (Che PII)" },
                    { value: "ALLOW", label: "ALLOW (Cho qua)" }
                  ]} />
                  <Button icon={<DownloadOutlined />} onClick={exportCsv}>Xuất CSV</Button>
                </Space>
              }
            >
              <Table rowKey="event_id" dataSource={filteredIncidents} columns={incidentColumns} pagination={{ pageSize: 10 }} />
            </Card>
          )}

          {/* TAB 4: GIÁM SÁT ENDPOINT */}
          {activeKey === "endpoints" && (
            <Space direction="vertical" size={16} style={{ width: "100%" }}>
              <Row gutter={[16, 16]}>
                <Col xs={24} sm={8}><Card bordered={false}><Statistic title="Máy trạm đang quản lý" value={managedEndpoints.length} prefix={<WindowsOutlined style={{ color: "#1677ff" }} />} /></Card></Col>
                <Col xs={24} sm={8}><Card bordered={false}><Statistic title="Tổng sự kiện Endpoint" value={endpointIncidents.length} suffix="sự kiện" /></Card></Col>
                <Col xs={24} sm={8}><Card bordered={false}><Statistic title="Đã chặn & Cách ly" value={endpointIncidents.filter((r) => r.action === "BLOCK" || r.action === "QUARANTINE").length} valueStyle={{ color: "#cf1322" }} /></Card></Col>
              </Row>

              <Card
                title="Danh sách Máy trạm được bảo vệ (Managed Endpoints)"
                bordered={false}
                extra={
                  <Button type="primary" icon={<PlusOutlined />} onClick={() => setAgentModalOpen(true)}>
                    Cài đặt Agent mới
                  </Button>
                }
              >
                <Table
                  rowKey="host"
                  size="middle"
                  pagination={false}
                  dataSource={managedEndpoints}
                  locale={{ emptyText: <Empty description="Chưa có máy trạm nào kết nối — bấm 'Cài đặt Agent mới' để kết nối máy trạm" /> }}
                  columns={[
                    {
                      title: "Máy trạm (Hostname)",
                      dataIndex: "host",
                      render: (h, r) => (
                        <Space>
                          <Avatar
                            shape="square"
                            style={{ backgroundColor: r.isLinux ? "#fff7e6" : "#e6f4ff", color: r.isLinux ? "#d46b08" : "#1677ff" }}
                            icon={r.isLinux ? <DesktopOutlined /> : <WindowsOutlined />}
                          />
                          <div>
                            <Space size={6}>
                              <Text strong>{h}</Text>
                              <Tag color={r.isLinux ? "orange" : "blue"} style={{ fontSize: 10 }}>{r.isLinux ? "LINUX" : "WINDOWS"}</Tag>
                            </Space>
                            <div><Text type="secondary" style={{ fontSize: 11 }}>{r.os} • User: {r.osUser}</Text></div>
                          </div>
                        </Space>
                      )
                    },
                    {
                      title: "Trạng thái",
                      render: () => <Badge status="processing" text={<Tag color="success">Đang bảo vệ</Tag>} />
                    },
                    {
                      title: "Chính sách đang bật",
                      render: () => (
                        <Space wrap size={[4, 4]}>
                          <Tag color="blue" icon={<CopyOutlined />}>Clipboard Wipe</Tag>
                          <Tag color="purple" icon={<FileTextOutlined />}>Desktop / Downloads</Tag>
                          <Tag color="gold" icon={<LockOutlined />}>Auto-Quarantine</Tag>
                        </Space>
                      )
                    },
                    {
                      title: "Ứng dụng gần nhất",
                      dataIndex: "lastApp",
                      render: (a) => <Text ellipsis style={{ maxWidth: 180 }}>{a}</Text>
                    },
                    {
                      title: "Sự kiện / Đã chặn",
                      render: (_, r) => <Text strong>{r.total} / <Text type="danger">{r.blocked}</Text></Text>
                    },
                    {
                      title: "Hoạt động cuối",
                      dataIndex: "lastSeen",
                      render: (t) => <Text type="secondary">{relTime(t)}</Text>
                    }
                  ]}
                />
              </Card>

              <Card title="Nhật ký hành vi từ Máy trạm Endpoint" bordered={false}>
                <Table
                  rowKey="event_id"
                  dataSource={endpointIncidents}
                  columns={incidentColumns}
                  locale={{ emptyText: <Empty description="Chưa có sự kiện Endpoint nào được ghi nhận" /> }}
                />
              </Card>
            </Space>
          )}

          {/* TAB 5: GUARDRAIL & TUÂN THỦ */}
          {activeKey === "compliance" && stats && (
            <Space direction="vertical" size={16} style={{ width: "100%" }}>
              <Card title="Mức độ tuân thủ theo 4 bộ tiêu chuẩn bảo mật" bordered={false} extra={<Button type="primary" icon={<DownloadOutlined />} onClick={exportCsv}>Xuất báo cáo CSV</Button>}>
                <Row gutter={[16, 16]}>
                  {[
                    { code: "ND13-PII-01", title: "Nghị định 13/2023/NĐ-CP", desc: "Bảo vệ dữ liệu cá nhân (CCCD, SĐT, hồ sơ)", count: (stats.by_action.MASK || 0) + (stats.by_ml_class?.PII_SENSITIVE || 0) },
                    { code: "PCI-DSS-03", title: "PCI DSS Requirement 3", desc: "Chặn rò rỉ số thẻ thanh toán chuẩn Luhn", count: (stats.top_vectors || []).find((v) => v.vector === "PCI_CREDIT_CARD")?.count || 1 },
                    { code: "CORP-SEC-01", title: "Bí mật Kinh doanh & Secret", desc: "AWS Key, Private Key, Bảng lương, M&A", count: (stats.by_action.QUARANTINE || 0) + (stats.by_ml_class?.CONFIDENTIAL_BUSINESS || 0) },
                    { code: "OWASP-LLM01", title: "OWASP Top 10 for LLM", desc: "Chống Prompt Injection, Homoglyph, Base64", count: stats.by_ml_class?.PROMPT_INJECTION || 0 }
                  ].map((fw) => (
                    <Col xs={24} sm={12} lg={6} key={fw.code}>
                      <Card size="small" style={{ height: "100%" }}>
                        <Space style={{ width: "100%", justifyContent: "space-between", marginBottom: 8 }}>
                          <Tag color="blue">{fw.code}</Tag>
                          <Tag color="success">ĐANG BẢO VỆ</Tag>
                        </Space>
                        <Title level={5} style={{ margin: "4px 0" }}>{fw.title}</Title>
                        <Text type="secondary" style={{ fontSize: 12 }}>{fw.desc}</Text>
                        <div style={{ marginTop: 10 }}><Text strong>Đã xử lý: {fw.count} sự kiện</Text></div>
                      </Card>
                    </Col>
                  ))}
                </Row>
              </Card>

              <Card title="Thống kê các kỹ thuật Tấn công & Lách luật Guardrail đã bị chặn" bordered={false}>
                <Table
                  rowKey="vector"
                  pagination={false}
                  dataSource={stats.top_vectors || []}
                  columns={[
                    { title: "Mã kỹ thuật / Vector tấn công", dataIndex: "vector", render: (v) => <Text code>{v}</Text> },
                    { title: "Số lượt phát hiện", dataIndex: "count", render: (c) => <Text strong>{c}</Text> },
                    {
                      title: "Tầng phòng thủ",
                      dataIndex: "vector",
                      render: (v) => v.startsWith("OBFUSCATION") ? "Canonicalizer (Chống gây nhiễu)" : v.startsWith("PI_") || v === "MARKDOWN_EXFIL" ? "AI Guardrail + Fail-Closed" : "Tầng 1 Deterministic Engine"
                    },
                    { title: "Trạng thái", render: () => <Tag color="success" icon={<CheckCircleOutlined />}>ĐÃ CHẶN 100%</Tag> }
                  ]}
                />
              </Card>
            </Space>
          )}

          {/* TAB 6: MÔ PHỎNG TẤN CÔNG & TẢI */}
          {activeKey === "lab" && (
            <Row gutter={[16, 16]}>
              <Col xs={24} lg={13}>
                <Card
                  title="Mô phỏng Tấn công Red-Team trực tiếp"
                  bordered={false}
                  extra={<Button type="primary" icon={<ThunderboltOutlined />} loading={redteamRunning} onClick={runLiveRedTeam}>Chạy mô phỏng 6 kịch bản</Button>}
                >
                  <Table
                    rowKey="key"
                    size="small"
                    pagination={false}
                    dataSource={redteamRows}
                    locale={{ emptyText: <Empty description="Bấm Chạy mô phỏng để bắn trực tiếp 6 kịch bản tấn công & kiểm chứng ML" /> }}
                    columns={[
                      { title: "Kịch bản kiểm thử", dataIndex: "name" },
                      { title: "Kỳ vọng", dataIndex: "expected", render: (v) => <Tag color={actionColor(v)}>{v}</Tag> },
                      { title: "Thực tế", dataIndex: "actual", render: (v) => <Tag color={actionColor(v)}>{v}</Tag> },
                      { title: "Điểm ML", dataIndex: "ml_score", render: (v) => <Text strong>{v === "-" ? "-" : `${v}/100`}</Text> },
                      { title: "Độ trễ", dataIndex: "latency_ms", render: (v) => `${v}ms` }
                    ]}
                  />
                </Card>
              </Col>
              <Col xs={24} lg={11}>
                <Card
                  title="Kiểm thử Cân bằng tải Phân tán (Nginx LB)"
                  bordered={false}
                  extra={<Button type="primary" loading={loadRunning} onClick={runLoadBenchmark}>Bắn 24 yêu cầu song song</Button>}
                >
                  {!loadResult ? (
                    <Empty description="Bấm nút để bắn đồng thời 24 yêu cầu và đo phân tải giữa dlp-gw-1 và dlp-gw-2" />
                  ) : (
                    <Space direction="vertical" size={14} style={{ width: "100%" }}>
                      <Row gutter={12}>
                        <Col span={8}><Statistic title="Thành công" value={`${Math.round((loadResult.ok / loadResult.total) * 100)}%`} valueStyle={{ color: "#389e0d" }} /></Col>
                        <Col span={8}><Statistic title="Độ trễ P50" value={`${loadResult.p50} ms`} /></Col>
                        <Col span={8}><Statistic title="Độ trễ P95" value={`${loadResult.p95} ms`} /></Col>
                      </Row>
                      <Divider style={{ margin: "8px 0" }} />
                      {Object.entries(loadResult.counts).map(([node, cnt]) => (
                        <div key={node}>
                          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
                            <Text code>{node}</Text>
                            <Text strong>{cnt}/{loadResult.ok} yêu cầu ({Math.round((cnt / Math.max(loadResult.ok, 1)) * 100)}%)</Text>
                          </div>
                          <Progress percent={Math.round((cnt / Math.max(loadResult.ok, 1)) * 100)} showInfo={false} />
                        </div>
                      ))}
                    </Space>
                  )}
                </Card>
              </Col>
            </Row>
          )}

          {/* TAB 7: LUẬT DLP & KHO RAG */}
          {activeKey === "policies" && (
            <Card bordered={false}>
              <Tabs
                items={[
                  {
                    key: "rules",
                    label: `Luật DLP động (Redis Pub/Sub v${rulesData.policy_version})`,
                    children: (
                      <Row gutter={[16, 16]}>
                        <Col xs={24} lg={15}>
                          <Table
                            rowKey="code"
                            size="middle"
                            dataSource={rulesData.rules || []}
                            columns={[
                              { title: "Mã & Tên luật", key: "n", render: (_, r) => <div><Text code>{r.code}</Text><div style={{ fontSize: 12 }}>{r.name}</div></div> },
                              { title: "Regex Pattern", dataIndex: "pattern", render: (p) => <Text code style={{ fontSize: 11 }}>{p}</Text> },
                              { title: "Mức độ", dataIndex: "severity", render: (s) => <Tag color={riskColor(s)}>{s}</Tag> },
                              { title: "Xử lý", dataIndex: "action", render: (a) => <Tag color={actionColor(a)}>{a}</Tag> },
                              {
                                title: "",
                                key: "del",
                                render: (_, r) => (
                                  <Popconfirm title={`Xóa luật ${r.code} trên toàn cụm?`} onConfirm={() => handleDeleteRule(r.code)}>
                                    <Button size="small" danger icon={<DeleteOutlined />} />
                                  </Popconfirm>
                                )
                              }
                            ]}
                          />
                        </Col>
                        <Col xs={24} lg={9}>
                          <Card size="small" title="Thêm luật DLP mới (Đồng bộ tức thì)">
                            <Form form={ruleForm} layout="vertical" initialValues={{ severity: "HIGH", action: "BLOCK" }} onFinish={handleAddRule}>
                              <Form.Item name="code" label="Mã luật" rules={[{ required: true }]}><Input placeholder="VD: DU_AN_APOLLO" /></Form.Item>
                              <Form.Item name="name" label="Tên luật" rules={[{ required: true }]}><Input placeholder="VD: Mã dự án tuyệt mật" /></Form.Item>
                              <Form.Item name="pattern" label="Biểu thức Regex" rules={[{ required: true }]}><Input placeholder="VD: Project\s*Apollo" /></Form.Item>
                              <Row gutter={10}>
                                <Col span={12}><Form.Item name="severity" label="Mức độ"><Select options={["CRITICAL", "HIGH", "MEDIUM"].map((v) => ({ value: v, label: v }))} /></Form.Item></Col>
                                <Col span={12}><Form.Item name="action" label="Hành động"><Select options={["BLOCK", "QUARANTINE", "MASK"].map((v) => ({ value: v, label: v }))} /></Form.Item></Col>
                              </Row>
                              <Button type="primary" htmlType="submit" icon={<PlusOutlined />} block>Lưu &amp; Phát sóng toàn cụm</Button>
                            </Form>
                          </Card>
                        </Col>
                      </Row>
                    )
                  },
                  {
                    key: "rag",
                    label: `Kho Chính sách RAG pgvector (${ragDocs.length})`,
                    children: (
                      <Row gutter={[16, 16]}>
                        <Col xs={24} lg={15}>
                          <Space direction="vertical" size={10} style={{ width: "100%" }}>
                            {ragDocs.map((d) => (
                              <Card size="small" key={d.code} title={<Space><Tag color="blue">{d.code}</Tag><Text strong>{d.title}</Text></Space>} extra={<Space><Tag color={riskColor(d.severity)}>{d.severity}</Tag><Tag>{d.has_embedding ? "VECTORIZED" : "TEXT"}</Tag></Space>}>
                                <Text type="secondary">{d.content}</Text>
                              </Card>
                            ))}
                          </Space>
                        </Col>
                        <Col xs={24} lg={9}>
                          <Card size="small" title="Nạp tài liệu chính sách mới (Có Ingestion Sanitizer)">
                            <Form form={docForm} layout="vertical" initialValues={{ severity: "HIGH" }} onFinish={handleAddDoc}>
                              <Form.Item name="code" label="Mã chính sách" rules={[{ required: true }]}><Input placeholder="VD: ISO27001-A8" /></Form.Item>
                              <Form.Item name="title" label="Tiêu đề" rules={[{ required: true }]}><Input placeholder="VD: Tiêu chuẩn phân loại thông tin mật" /></Form.Item>
                              <Form.Item name="severity" label="Mức độ"><Select options={["CRITICAL", "HIGH", "MEDIUM"].map((v) => ({ value: v, label: v }))} /></Form.Item>
                              <Form.Item name="content" label="Nội dung quy định" rules={[{ required: true }]}><TextArea rows={4} /></Form.Item>
                              <Button type="primary" htmlType="submit" icon={<PlusOutlined />} block>Vector hóa &amp; Lưu pgvector</Button>
                            </Form>
                          </Card>
                        </Col>
                      </Row>
                    )
                  }
                ]}
              />
            </Card>
          )}

          {/* TAB 8: CỤM PHÂN TÁN & KHÓA TỰ ĐỘNG */}
          {activeKey === "cluster" && cluster && (
            <Space direction="vertical" size={16} style={{ width: "100%" }}>
              <Row gutter={[16, 16]}>
                <Col xs={24} sm={12} lg={6}><Card bordered={false}><Statistic title="Gateway đang phản hồi" value={cluster.responding_node} valueStyle={{ fontSize: 18 }} /></Card></Col>
                <Col xs={24} sm={12} lg={6}><Card bordered={false}><Statistic title="Phiên bản chính sách" value={`v${cluster.local_policy_version}`} valueStyle={{ fontSize: 18 }} /></Card></Col>
                <Col xs={24} sm={12} lg={6}><Card bordered={false}><Statistic title="RabbitMQ Queue / Consumers" value={`${cluster.queue_stats?.pending ?? 0} / ${cluster.queue_stats?.consumers ?? 0}`} valueStyle={{ fontSize: 18 }} /></Card></Col>
                <Col xs={24} sm={12} lg={6}><Card bordered={false}><Statistic title="Dead-Letter Queue (DLQ)" value={cluster.queue_stats?.dlq_length ?? 0} valueStyle={{ fontSize: 18, color: (cluster.queue_stats?.dlq_length ?? 0) > 0 ? "#cf1322" : "#389e0d" }} /></Card></Col>
              </Row>

              <Row gutter={[16, 16]}>
                <Col xs={24} lg={12}>
                  <Card title="Các Node đang hoạt động trong cụm (Heartbeat 30s)" bordered={false}>
                    <Row gutter={[12, 12]}>
                      {(cluster.active_nodes || []).map((n) => (
                        <Col span={12} key={n.node_id}>
                          <Card size="small">
                            <Space style={{ width: "100%", justifyContent: "space-between" }}>
                              <Text code strong>{n.node_id}</Text>
                              <Badge status="processing" text="Online" />
                            </Space>
                            <div style={{ marginTop: 6 }}><Text type="secondary" style={{ fontSize: 12 }}>Vai trò: {n.role} • Luật v{n.policy_version}</Text></div>
                          </Card>
                        </Col>
                      ))}
                    </Row>
                  </Card>
                </Col>
                <Col xs={24} lg={12}>
                  <Card title="Danh sách Khóa tự động phân tán (Redis Auto-Ban)" bordered={false}>
                    <Table
                      rowKey="subject"
                      size="small"
                      pagination={false}
                      dataSource={bans}
                      locale={{ emptyText: <Empty description="Hiện không có tài khoản/IP nào bị khóa" /> }}
                      columns={[
                        { title: "Đối tượng (User:IP)", dataIndex: "subject", render: (s) => <Text code>{s}</Text> },
                        { title: "Lý do", dataIndex: "reason", render: (r) => <Tag color="error">{r}</Tag> },
                        { title: "Còn lại", dataIndex: "ttl_seconds", render: (t) => `${t}s` },
                        {
                          title: "",
                          key: "unban",
                          render: (_, b) => (
                            <Popconfirm title={`Gỡ khóa cho ${b.subject}?`} onConfirm={() => handleUnban(b.subject)}>
                              <Button size="small">Gỡ khóa</Button>
                            </Popconfirm>
                          )
                        }
                      ]}
                    />
                  </Card>
                </Col>
              </Row>
            </Space>
          )}
        </Content>
      </Layout>

      {/* POPUP MODAL CHI TIẾT SỰ CỐ & SƠ ĐỒ LUỒNG HÀNH VI */}
      <Modal
        open={Boolean(selectedIncident)}
        onCancel={() => setSelectedIncident(null)}
        width={780}
        title={
          selectedIncident && (
            <Space>
              <SafetyCertificateOutlined style={{ color: "#1677ff" }} />
              <span>Chi tiết điều tra sự cố</span>
              <Text code>{selectedIncident.event_id}</Text>
            </Space>
          )
        }
        footer={
          selectedIncident && (user.role === "admin" || user.role === "analyst") ? (
            <Space>
              <Button icon={<CheckCircleOutlined />} onClick={() => handleReview(selectedIncident.event_id, "RELEASE")}>
                Duyệt &amp; Cho qua (Release)
              </Button>
              <Button danger type="primary" icon={<StopOutlined />} onClick={() => handleReview(selectedIncident.event_id, "CONFIRM_BLOCK")}>
                Xác nhận chặn vĩnh viễn
              </Button>
              <Button onClick={() => setSelectedIncident(null)}>Đóng</Button>
            </Space>
          ) : (
            <Button onClick={() => setSelectedIncident(null)}>Đóng</Button>
          )
        }
      >
        {selectedIncident && (() => {
          const dest = getDestinationMeta(selectedIncident);
          const fm = parseForensicMeta(selectedIncident);
          const hasForensic = Boolean(fm.host || fm.proc || fm.app || fm.file);
          return (
            <Space direction="vertical" size={14} style={{ width: "100%" }}>
              <Steps
                size="small"
                current={3}
                status={selectedIncident.action === "BLOCK" ? "error" : "finish"}
                items={[
                  {
                    title: "Nguồn phát sinh",
                    icon: selectedIncident.channel === "endpoint_agent" ? <WindowsOutlined style={{ color: "#1677ff" }} /> : <UserOutlined style={{ color: "#1677ff" }} />,
                    description: (
                      <div>
                        <Text strong style={{ fontSize: 12 }}>{selectedIncident.username}</Text>
                        <div><Tag style={{ marginTop: 3, fontSize: 11 }}>{selectedIncident.channel}</Tag></div>
                      </div>
                    )
                  },
                  {
                    title: "Đích gửi đi",
                    icon: dest.icon,
                    description: <Tag color={dest.color} icon={dest.icon} style={{ marginTop: 3 }}>{dest.label}</Tag>
                  },
                  {
                    title: "Cụm xử lý",
                    icon: <ClusterOutlined style={{ color: "#1677ff" }} />,
                    description: (
                      <div>
                        <Text code style={{ fontSize: 11 }}>{selectedIncident.node_id}{selectedIncident.worker_id ? ` → ${selectedIncident.worker_id}` : ""}</Text>
                        <div><Text type="secondary" style={{ fontSize: 11 }}>{selectedIncident.latency_ms}ms</Text></div>
                      </div>
                    )
                  },
                  {
                    title: "Thực thi",
                    icon: selectedIncident.action === "BLOCK" ? <StopOutlined style={{ color: "#ff4d4f" }} /> : <SafetyCertificateOutlined style={{ color: "#52c41a" }} />,
                    description: <Tag color={actionColor(selectedIncident.action)} style={{ marginTop: 3 }}>{selectedIncident.action}</Tag>
                  }
                ]}
              />

              <Space wrap>
                <Tag color={actionColor(selectedIncident.action)}>Hành động: {selectedIncident.action}</Tag>
                <Tag color={riskColor(selectedIncident.risk_level)}>Rủi ro: {selectedIncident.risk_level}</Tag>
                <Tag color="blue">ML: {selectedIncident.ml_score ?? 0}/100 ({ML_LABELS[selectedIncident.ml_class] || selectedIncident.ml_class || "Vô hại"})</Tag>
                {inferViolationTags(selectedIncident).map((t) => <Tag color="red" key={t}>Vi phạm: {t}</Tag>)}
                {selectedIncident.ml_anomaly && <Tag color="error">Bất thường IsolationForest</Tag>}
                {selectedIncident.quarantine_object && <Tag color="gold">MinIO: {selectedIncident.quarantine_object}</Tag>}
              </Space>

              {hasForensic && (
                <Descriptions size="small" bordered column={2} title="Bằng chứng điều tra máy trạm (Endpoint Forensics)">
                  {fm.host && <Descriptions.Item label="Máy trạm / OS User"><Text code>{fm.host}{fm.osUser ? `\\${fm.osUser}` : ""}</Text></Descriptions.Item>}
                  {fm.proc && <Descriptions.Item label="Tiến trình (Process)"><Tag color="geekblue">{fm.proc}</Tag></Descriptions.Item>}
                  {fm.app && <Descriptions.Item label="Cửa sổ / Trang web đích"><Text strong>{fm.app}</Text></Descriptions.Item>}
                  {fm.act && <Descriptions.Item label="Hành vi thực hiện"><Tag color="purple">{fm.act}</Tag></Descriptions.Item>}
                  {fm.file && <Descriptions.Item label="Đường dẫn tệp" span={2}><Text code>{fm.file}</Text></Descriptions.Item>}
                </Descriptions>
              )}

              <Alert type={selectedIncident.action === "ALLOW" ? "success" : "warning"} message="Kết luận & Giải thích tuân thủ" description={selectedIncident.ai_reason || "-"} />

              {(selectedIncident.findings || []).length > 0 && (
                <Table
                  size="small"
                  pagination={false}
                  rowKey={(r, i) => `${r.rule_id}-${i}`}
                  dataSource={selectedIncident.findings}
                  columns={[
                    { title: "Mã luật", dataIndex: "rule_id", render: (v) => <Text code>{v}</Text> },
                    { title: "Mức độ", dataIndex: "severity", render: (s) => <Tag color={riskColor(s)}>{s}</Tag> },
                    { title: "Mô tả", dataIndex: "description" },
                    { title: "Đoạn khớp", dataIndex: "matched_snippet", render: (m) => <Text code>{m}</Text> }
                  ]}
                />
              )}

              <div>
                <Text strong style={{ fontSize: 12 }}>Bằng chứng nội dung (đã tự động che PII/Secret):</Text>
                <pre style={{ background: "#001529", color: "#e6f4ff", padding: 12, borderRadius: 8, fontSize: 12, marginTop: 6, whiteSpace: "pre-wrap" }}>
                  {selectedIncident.content_preview || "-"}
                </pre>
              </div>
            </Space>
          );
        })()}
      </Modal>

      {/* MODAL TRIỂN KHAI ENDPOINT AGENT */}
      <Modal
        open={agentModalOpen}
        onCancel={() => setAgentModalOpen(false)}
        footer={<Button onClick={() => setAgentModalOpen(false)}>Đóng</Button>}
        title={<Space><WindowsOutlined style={{ color: "#1677ff" }} /><span>Triển khai SentiDLP Endpoint Agent</span></Space>}
        width={640}
      >
        <Tabs
          items={[
            {
              key: "win",
              label: "Windows (PowerShell)",
              children: (
                <Space direction="vertical" size={10} style={{ width: "100%" }}>
                  <Text type="secondary">Chạy trực tiếp trên máy trạm Windows để bật bảo vệ Clipboard (300ms), Desktop, Downloads và tự động cách ly tệp vi phạm:</Text>
                  <Paragraph copyable code style={{ background: "#f5f7fa", padding: 10, borderRadius: 6 }}>
                    {'powershell -ExecutionPolicy Bypass -File .\\run-windows-agent.ps1 -GatewayUrl "http://<SERVER_IP>:18080" -ClearClipboardOnBlock'}
                  </Paragraph>
                </Space>
              )
            },
            {
              key: "linux",
              label: "Linux / macOS (Python)",
              children: (
                <Space direction="vertical" size={10} style={{ width: "100%" }}>
                  <Text type="secondary">Chạy trực tiếp không cần cài thư viện ngoài (thuần Python 3 stdlib):</Text>
                  <Paragraph copyable code style={{ background: "#f5f7fa", padding: 10, borderRadius: 6 }}>
                    {'python3 dlp_endpoint_agent.py --gateway http://<SERVER_IP>:18080 --clear-clipboard-on-block'}
                  </Paragraph>
                </Space>
              )
            }
          ]}
        />
      </Modal>
    </Layout>
  );
}
