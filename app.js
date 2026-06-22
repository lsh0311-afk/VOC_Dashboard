const rawInput = document.querySelector("#rawInput");
const loadSampleButton = document.querySelector("#loadSampleButton");
const analyzeButton = document.querySelector("#analyzeButton");
const aiAnalyzeButton = document.querySelector("#aiAnalyzeButton");
const resetButton = document.querySelector("#resetButton");
const messageArea = document.querySelector("#messageArea");
const apiKeyInput = document.querySelector("#apiKeyInput");
const saveApiKeyButton = document.querySelector("#saveApiKeyButton");
const deleteApiKeyButton = document.querySelector("#deleteApiKeyButton");
const apiKeyStatus = document.querySelector("#apiKeyStatus");

const totalCount = document.querySelector("#totalCount");
const criticalCount = document.querySelector("#criticalCount");
const highCount = document.querySelector("#highCount");
const riskScore = document.querySelector("#riskScore");
const riskStatusText = document.querySelector("#riskStatusText");
const riskChartPlaceholder = document.querySelector("#riskChartPlaceholder");
const categoryChartPlaceholder = document.querySelector("#categoryChartPlaceholder");
const riskChartCanvas = document.querySelector("#riskChart");
const categoryChartCanvas = document.querySelector("#categoryChart");
const resultTableBody = document.querySelector("#resultTableBody");
const tableEmptyState = document.querySelector("#tableEmptyState");
const copyJsonButton = document.querySelector("#copyJsonButton");

const sampleFileName = "securex_voc_logs_sample.txt";
const apiKeyStorageName = "securex_api_key";
const openAiResponsesUrl = "https://api.openai.com/v1/responses";
const MODEL_NAME = "gpt-4o-mini";

const classificationRules = {
  AUTH: {
    categoryLabel: "인증/접근 제어",
    codes: {
      AUTH_FAIL: {
        severity: "HIGH",
        summary: "인증 실패 발생",
        action: "인증 로그와 사용자 계정 상태 확인",
      },
      CERT_EXPIRED: {
        severity: "HIGH",
        summary: "인증서 만료 발생",
        action: "인증서 만료일과 갱신 상태 확인",
      },
      MFA_BYPASS: {
        severity: "CRITICAL",
        summary: "다중 인증 우회 의심",
        action: "MFA 정책과 우회 시도 이력 즉시 점검",
      },
      TOKEN_INVALID: {
        severity: "MEDIUM",
        summary: "유효하지 않은 토큰 사용",
        action: "토큰 발급 이력과 세션 정책 확인",
      },
    },
  },
  ENDPOINT: {
    categoryLabel: "단말/에이전트",
    codes: {
      AGENT_OFFLINE: {
        severity: "HIGH",
        summary: "Agent 오프라인 발생",
        action: "Agent 서비스 상태와 단말 네트워크 연결 확인",
      },
      AGENT_CRASH: {
        severity: "HIGH",
        summary: "Agent 비정상 종료 발생",
        action: "Agent 오류 로그와 최근 업데이트 이력 확인",
      },
      BSOD_REPORTED: {
        severity: "MEDIUM",
        summary: "단말 블루스크린 보고",
        action: "단말 이벤트 로그와 드라이버 충돌 여부 확인",
      },
    },
  },
  POLICY: {
    categoryLabel: "정책/설정",
    codes: {
      POLICY_DELAY: {
        severity: "MEDIUM",
        summary: "정책 반영 지연 발생",
        action: "정책 배포 상태와 그룹 매핑 확인",
      },
      POLICY_VIOLATION: {
        severity: "HIGH",
        summary: "정책 위반 탐지",
        action: "위반 정책과 대상 단말의 예외 설정 확인",
      },
      CONFIG_ERROR: {
        severity: "MEDIUM",
        summary: "설정 오류 발생",
        action: "최근 설정 변경 내역과 적용 대상 확인",
      },
    },
  },
  NETWORK: {
    categoryLabel: "네트워크/연결",
    codes: {
      TIMEOUT: {
        severity: "MEDIUM",
        summary: "네트워크 타임아웃 발생",
        action: "서버 응답 시간과 방화벽 정책 확인",
      },
      CONNECTION_RESET: {
        severity: "MEDIUM",
        summary: "연결 초기화 발생",
        action: "중간 네트워크 장비와 세션 종료 로그 확인",
      },
      DNS_FAIL: {
        severity: "HIGH",
        summary: "DNS 조회 실패 발생",
        action: "DNS 서버 상태와 도메인 응답 확인",
      },
      PACKET_LOSS: {
        severity: "MEDIUM",
        summary: "패킷 손실 발생",
        action: "구간별 네트워크 품질과 장비 상태 확인",
      },
    },
  },
  WEB: {
    categoryLabel: "웹/CWP/차단",
    codes: {
      CWP_REDIRECT_FAIL: {
        severity: "HIGH",
        summary: "CWP 리다이렉트 실패",
        action: "CWP 정책, DNS 응답, HTTPS 리다이렉트 동작 확인",
      },
      SSL_CERT_WARNING: {
        severity: "MEDIUM",
        summary: "SSL 인증서 경고 발생",
        action: "인증서 유효기간과 신뢰 체인 확인",
      },
      WEB_BLOCK: {
        severity: "LOW",
        summary: "웹 차단 이벤트 발생",
        action: "차단 정책과 사용자 접근 URL 확인",
      },
    },
  },
  EDR: {
    categoryLabel: "위협 탐지/대응",
    codes: {
      EDR_THREAT_DETECTED: {
        severity: "CRITICAL",
        summary: "EDR 위협 탐지 발생",
        action: "탐지 파일과 프로세스 이력을 확인하고 격리 여부 판단",
      },
      PROCESS_TERMINATED: {
        severity: "HIGH",
        summary: "의심 프로세스 종료 발생",
        action: "종료된 프로세스와 실행 경로 확인",
      },
      FILE_DELETED: {
        severity: "MEDIUM",
        summary: "파일 삭제 대응 발생",
        action: "삭제 파일 경로와 대응 정책 확인",
      },
    },
  },
  SYSTEM: {
    categoryLabel: "시스템/서버",
    codes: {
      DB_CONNECTION_REFUSED: {
        severity: "CRITICAL",
        summary: "DB 연결 거부 발생",
        action: "DB 서버 상태와 접근 권한, 연결 제한 확인",
      },
      MEMORY_OVERFLOW: {
        severity: "CRITICAL",
        summary: "메모리 오버플로우 발생",
        action: "서버 메모리 사용량과 장애 로그 즉시 확인",
      },
    },
  },
};

const severityWeights = {
  CRITICAL: 10,
  HIGH: 5,
  MEDIUM: 2,
  LOW: 1,
};

const severityOrder = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
};

const severityColors = {
  CRITICAL: "#EF4444",
  HIGH: "#F97316",
  MEDIUM: "#EAB308",
  LOW: "#22C55E",
};

const chartTextColor = "#E8EEF8";
const chartMutedColor = "#9CADC7";
const chartGridColor = "rgba(156, 173, 199, 0.18)";

let riskChartInstance = null;
let categoryChartInstance = null;
let currentAnalysisResults = [];

const fallbackSampleText = `[2026-05-26 14:22:05] [ERROR] [SecureX-Auth] AUTH_FAIL - 사내 인증 서버 응답 지연으로 사용자 인증 실패
VOC: 일부 사용자가 업무망 접속 시 인증 화면이 반복 표시되어 네트워크 접근이 지연됩니다.

[2026-05-26 15:04:20] [ERROR] [SecureX-Agent] AGENT_OFFLINE - 단말 에이전트가 관리 콘솔에서 오프라인으로 표시됨
VOC: 특정 부서 PC의 Agent 상태가 회색으로 보이며 정책 반영 여부를 확인하기 어렵습니다.

[2026-05-26 16:02:15] [ERROR] [SecureX-CWP] CWP_REDIRECT_FAIL - 차단 안내 페이지 리다이렉트 실패
VOC: 차단된 사용자가 안내 페이지 대신 브라우저 오류만 확인하고 있습니다.

[2026-05-26 15:31:09] [ERROR] [SecureX-Policy] POLICY_DELAY - 변경된 정책이 일부 단말에 지연 반영됨
VOC: 특정 부서에만 보안 정책이 늦게 적용되어 운영자가 확인을 요청했습니다.

[2026-05-26 17:10:05] [ERROR] [SecureX-EDR] EDR_THREAT_DETECTED - 의심 행위가 탐지되어 보안 알림 발생
VOC: 단말에서 보안 경고가 반복 표시되어 실제 위협 여부 확인이 필요합니다.`;

function setMessage(text, tone = "default") {
  messageArea.textContent = text;
  messageArea.dataset.tone = tone;
}

function setApiKeyStatus(text, tone = "default") {
  apiKeyStatus.textContent = text;
  apiKeyStatus.dataset.tone = tone;
}

function initializeApiKeyStatus() {
  const savedKey = localStorage.getItem(apiKeyStorageName);

  if (savedKey) {
    setApiKeyStatus("저장된 API Key가 있습니다. AI 분석 실행에 사용할 수 있습니다.");
    apiKeyInput.placeholder = "저장된 API Key가 있습니다";
    return;
  }

  setApiKeyStatus("저장된 API Key가 없습니다.");
}

function saveApiKey() {
  const apiKey = apiKeyInput.value.trim();

  if (!apiKey) {
    setApiKeyStatus("저장할 API Key를 입력해 주세요.", "error");
    apiKeyInput.focus();
    return;
  }

  localStorage.setItem(apiKeyStorageName, apiKey);
  apiKeyInput.value = "";
  apiKeyInput.placeholder = "저장된 API Key가 있습니다";
  setApiKeyStatus("API Key를 LocalStorage에 저장했습니다. 실습용으로만 사용하세요.");
}

function deleteApiKey() {
  localStorage.removeItem(apiKeyStorageName);
  apiKeyInput.value = "";
  apiKeyInput.placeholder = "OpenAI API Key를 입력하세요";
  setApiKeyStatus("저장된 API Key를 삭제했습니다.");
}

async function loadSampleData() {
  setMessage("샘플 데이터를 불러오는 중입니다.");

  try {
    const response = await fetch(sampleFileName, { cache: "no-store" });

    if (!response.ok) {
      throw new Error("샘플 파일 응답 오류");
    }

    rawInput.value = await response.text();
    setMessage("securex_voc_logs_sample.txt 파일 내용을 입력창에 불러왔습니다.");
  } catch (error) {
    rawInput.value = fallbackSampleText;
    setMessage("브라우저 보안 정책으로 TXT 파일을 직접 읽지 못해 내장 샘플 데이터를 입력했습니다.");
  }
}

function runLocalDemoAnalysis() {
  const text = rawInput.value.trim();

  if (!text) {
    setMessage("분석할 VOC 또는 에러 로그 원문을 입력해 주세요.", "error");
    rawInput.focus();
    return;
  }

  const analysisResults = createKeywordAnalysisResults(text);
  renderAnalysisResults(analysisResults);

  if (analysisResults.length === 0) {
    setMessage("분류 기준에 해당하는 에러 코드를 찾지 못했습니다. 샘플 데이터를 불러온 뒤 다시 실행해 보세요.", "error");
    return;
  }

  setMessage("API를 사용하지 않는 데모 분석입니다.");
}

async function runAiAnalysis() {
  const text = rawInput.value.trim();
  const apiKey = localStorage.getItem(apiKeyStorageName);

  if (!apiKey) {
    setMessage("API Key가 없어 AI 분석을 실행하지 않았습니다. OpenAI API Key를 입력하고 저장해 주세요.", "error");
    setApiKeyStatus("securex_api_key가 LocalStorage에 없습니다.", "error");
    return;
  }

  if (!text) {
    setMessage("AI 분석에 사용할 VOC 또는 에러 로그 원문을 입력해 주세요.", "error");
    rawInput.focus();
    return;
  }

  setMessage("AI 분석 중입니다...");
  aiAnalyzeButton.disabled = true;
  analyzeButton.disabled = true;

  try {
    const response = await fetch(openAiResponsesUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model: MODEL_NAME,
        instructions: buildAiInstructions(),
        input: buildAiInput(text),
      }),
    });

    if (!response.ok) {
      throw new Error(getApiErrorMessage(response.status));
    }

    const data = await response.json();
    const analysisResults = parseAiAnalysisResults(data);
    renderAnalysisResults(analysisResults);
    setMessage("OpenAI API 기반 AI 분석 결과를 표시했습니다.");
  } catch (error) {
    setMessage(getUserFacingErrorMessage(error), "error");
  } finally {
    aiAnalyzeButton.disabled = false;
    analyzeButton.disabled = false;
  }
}

function renderAnalysisResults(analysisResults) {
  const sortedResults = sortAnalysisResults(analysisResults);
  currentAnalysisResults = sortedResults;

  const total = sortedResults.reduce((sum, item) => sum + item.affectedCount, 0);
  const critical = countSeverity(sortedResults, "CRITICAL");
  const high = countSeverity(sortedResults, "HIGH");
  const score = calculateRiskScore(sortedResults);

  totalCount.textContent = total;
  criticalCount.textContent = critical;
  highCount.textContent = high;
  riskScore.textContent = score;
  riskStatusText.textContent = getRiskStatusText(score);
  riskStatusText.className = `risk-status ${getRiskStatusClass(score)}`;

  renderTemporaryCharts(sortedResults);
  renderTableRows(sortedResults);
}

function createKeywordAnalysisResults(text) {
  const lines = text.split(/\r?\n/).filter((line) => line.trim());
  const results = [];
  let nextId = 1;

  Object.entries(classificationRules).forEach(([category, rule]) => {
    Object.entries(rule.codes).forEach(([errorCode, codeRule]) => {
      const matchedLines = lines.filter((line) => line.includes(errorCode));

      if (matchedLines.length === 0) {
        return;
      }

      results.push({
        id: nextId,
        severity: codeRule.severity,
        category,
        categoryLabel: rule.categoryLabel,
        errorCode,
        summary: codeRule.summary,
        affectedCount: matchedLines.length,
        action: codeRule.action,
        rawText: matchedLines[0].slice(0, 140),
      });
      nextId += 1;
    });
  });

  return results;
}

function countSeverity(results, severity) {
  return results
    .filter((item) => item.severity === severity)
    .reduce((sum, item) => sum + item.affectedCount, 0);
}

function calculateRiskScore(results) {
  const score = results.reduce((sum, item) => {
    return sum + (severityWeights[item.severity] * item.affectedCount);
  }, 0);

  return Math.min(100, score);
}

function sortAnalysisResults(results) {
  return [...results].sort((a, b) => {
    const severityDiff = (severityOrder[a.severity] ?? 99) - (severityOrder[b.severity] ?? 99);

    if (severityDiff !== 0) {
      return severityDiff;
    }

    return (a.id || 0) - (b.id || 0);
  });
}

function getRiskStatusText(score) {
  if (score >= 80) {
    return "위험";
  }

  if (score >= 50) {
    return "경고";
  }

  if (score >= 20) {
    return "주의";
  }

  return "정상";
}

function getRiskStatusClass(score) {
  if (score >= 80) {
    return "danger";
  }

  if (score >= 50) {
    return "warning";
  }

  if (score >= 20) {
    return "caution";
  }

  return "normal";
}

function buildAiInstructions() {
  return `너는 SecureX 기술 VOC와 에러 로그를 구조화된 JSON으로 변환하는 분석 도우미다.
응답은 반드시 JSON 배열만 반환한다.
설명 문장, 마크다운, 코드블록, 주석, 추가 텍스트는 절대 포함하지 않는다.

반환 형식:
[
  {
    "id": 1,
    "severity": "HIGH",
    "category": "AUTH",
    "categoryLabel": "인증/접근 제어",
    "errorCode": "AUTH_FAIL",
    "summary": "인증 실패 발생",
    "affectedCount": 1,
    "action": "인증 로그 확인",
    "rawText": "원본 로그 일부"
  }
]

필드 규칙:
- id는 1부터 시작하는 숫자다.
- severity는 CRITICAL, HIGH, MEDIUM, LOW 중 하나만 사용한다.
- category는 AUTH, ENDPOINT, POLICY, NETWORK, WEB, EDR, SYSTEM 중 하나만 사용한다.
- categoryLabel은 분류 기준의 한국어 라벨을 사용한다.
- affectedCount는 같은 에러 코드가 감지된 건수다.
- rawText는 판단 근거가 되는 원본 로그 일부를 140자 이내로 넣는다.
- 감지할 내용이 없으면 빈 배열 []을 반환한다.

분류 기준:
${JSON.stringify(classificationRules, null, 2)}`;
}

function buildAiInput(text) {
  return `아래 RAW VOC/에러 로그 텍스트를 분석해서 지정된 JSON 배열 형식으로만 반환해줘.

${text}`;
}

function parseAiAnalysisResults(data) {
  const outputText = data.output_text || extractOutputText(data);
  let parsed;

  try {
    parsed = JSON.parse(cleanJsonText(outputText));
  } catch (error) {
    throw new Error("AI 응답을 표 형식으로 변환하지 못했습니다. 다시 시도해 주세요.");
  }

  if (!Array.isArray(parsed)) {
    throw new Error("AI 응답을 표 형식으로 변환하지 못했습니다. 다시 시도해 주세요.");
  }

  return parsed.map((item, index) => normalizeAnalysisResult(item, index));
}

function extractOutputText(data) {
  return (data.output || [])
    .flatMap((item) => item.content || [])
    .map((content) => content.text || "")
    .join("\n")
    .trim();
}

function cleanJsonText(text) {
  const cleaned = text
    .trim()
    .replace(/^```(?:json)?\s*/i, "")
    .replace(/\s*```$/i, "")
    .trim();

  const arrayStart = cleaned.indexOf("[");
  const arrayEnd = cleaned.lastIndexOf("]");

  if (arrayStart !== -1 && arrayEnd !== -1 && arrayEnd > arrayStart) {
    return cleaned.slice(arrayStart, arrayEnd + 1);
  }

  return cleaned;
}

function getUserFacingErrorMessage(error) {
  const knownMessages = [
    "API Key가 유효하지 않습니다.",
    "API 호출 한도를 초과했습니다. 잠시 후 다시 시도해 주세요.",
    "OpenAI 서버 오류입니다. 잠시 후 다시 시도해 주세요.",
    "분석 중 문제가 발생했습니다. 입력값과 API Key를 확인해 주세요.",
    "AI 응답을 표 형식으로 변환하지 못했습니다. 다시 시도해 주세요.",
  ];

  if (knownMessages.includes(error.message)) {
    return error.message;
  }

  return "분석 중 문제가 발생했습니다. 입력값과 API Key를 확인해 주세요.";
}

function getApiErrorMessage(status) {
  if (status === 401) {
    return "API Key가 유효하지 않습니다.";
  }

  if (status === 429) {
    return "API 호출 한도를 초과했습니다. 잠시 후 다시 시도해 주세요.";
  }

  if (status >= 500) {
    return "OpenAI 서버 오류입니다. 잠시 후 다시 시도해 주세요.";
  }

  return "분석 중 문제가 발생했습니다. 입력값과 API Key를 확인해 주세요.";
}

function normalizeAnalysisResult(item, index) {
  const categoryRule = classificationRules[item.category] || {};
  const codeRule = categoryRule.codes?.[item.errorCode] || {};

  return {
    id: Number(item.id) || index + 1,
    severity: item.severity || codeRule.severity || "MEDIUM",
    category: item.category || "SYSTEM",
    categoryLabel: item.categoryLabel || categoryRule.categoryLabel || "시스템/서버",
    errorCode: item.errorCode || "UNKNOWN",
    summary: item.summary || "AI 분석 결과 요약 없음",
    affectedCount: Number(item.affectedCount) || 1,
    action: item.action || "담당자가 원본 로그를 확인",
    rawText: item.rawText || "",
  };
}

function renderTemporaryCharts(results) {
  const severityCounts = getSeverityCounts(results);
  const categoryCounts = getCategoryCounts(results);

  riskChartPlaceholder.classList.add("is-active");
  categoryChartPlaceholder.classList.add("is-active");

  if (!window.Chart) {
    setMessage("Chart.js CDN을 불러오지 못해 차트를 표시할 수 없습니다. 인터넷 연결을 확인해 주세요.", "error");
    return;
  }

  destroyCharts();
  renderRiskDoughnutChart(severityCounts);
  renderCategoryBarChart(categoryCounts);
}

function getSeverityCounts(results) {
  return {
    CRITICAL: countSeverity(results, "CRITICAL"),
    HIGH: countSeverity(results, "HIGH"),
    MEDIUM: countSeverity(results, "MEDIUM"),
    LOW: countSeverity(results, "LOW"),
  };
}

function getCategoryCounts(results) {
  return Object.keys(classificationRules).map((category) => {
    const count = results
      .filter((item) => item.category === category)
      .reduce((sum, item) => sum + item.affectedCount, 0);

    return { category, count };
  }).filter((item) => item.count > 0);
}

function renderRiskDoughnutChart(severityCounts) {
  const labels = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
  const data = labels.map((label) => severityCounts[label]);

  riskChartInstance = new Chart(riskChartCanvas, {
    type: "doughnut",
    data: {
      labels,
      datasets: [
        {
          data,
          backgroundColor: labels.map((label) => severityColors[label]),
          borderColor: "#101A2D",
          borderWidth: 2,
          hoverOffset: 8,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          position: "bottom",
          labels: {
            color: chartTextColor,
            padding: 16,
            boxWidth: 14,
            font: {
              family: "'Segoe UI', 'Malgun Gothic', Arial, sans-serif",
              size: 12,
              weight: "bold",
            },
          },
        },
        tooltip: {
          callbacks: {
            label: (context) => `${context.label}: ${context.raw}건`,
          },
        },
      },
      cutout: "62%",
    },
  });
}

function renderCategoryBarChart(categoryCounts) {
  const rows = categoryCounts.length > 0
    ? categoryCounts
    : [{ category: "감지 없음", count: 0 }];

  categoryChartInstance = new Chart(categoryChartCanvas, {
    type: "bar",
    data: {
      labels: rows.map((item) => item.category),
      datasets: [
        {
          label: "발생 건수",
          data: rows.map((item) => item.count),
          backgroundColor: "rgba(40, 215, 181, 0.72)",
          borderColor: "#28D7B5",
          borderWidth: 1,
          borderRadius: 8,
          barThickness: 24,
        },
      ],
    },
    options: {
      indexAxis: "y",
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          labels: {
            color: chartTextColor,
            font: {
              family: "'Segoe UI', 'Malgun Gothic', Arial, sans-serif",
              size: 12,
              weight: "bold",
            },
          },
        },
        tooltip: {
          callbacks: {
            label: (context) => `발생 건수: ${context.raw}건`,
          },
        },
      },
      scales: {
        x: {
          beginAtZero: true,
          ticks: {
            color: chartMutedColor,
            precision: 0,
          },
          grid: {
            color: chartGridColor,
          },
        },
        y: {
          ticks: {
            color: chartTextColor,
            font: {
              weight: "bold",
            },
          },
          grid: {
            color: "rgba(156, 173, 199, 0.08)",
          },
        },
      },
    },
  });
}

function destroyCharts() {
  if (riskChartInstance) {
    riskChartInstance.destroy();
    riskChartInstance = null;
  }

  if (categoryChartInstance) {
    categoryChartInstance.destroy();
    categoryChartInstance = null;
  }
}

function renderTableRows(results) {
  resultTableBody.innerHTML = "";

  if (results.length === 0) {
    tableEmptyState.textContent = "분석 결과가 없습니다.";
    return;
  }

  results.forEach((result, index) => {
    const row = document.createElement("tr");
    row.innerHTML = `
      <td>${result.id || index + 1}</td>
      <td><span class="risk-pill ${getRiskClass(result.severity)}">${result.severity}</span></td>
      <td>${result.category}<br><small>${result.categoryLabel}</small></td>
      <td>${result.errorCode}</td>
      <td>${result.summary}<br><small>영향 건수: ${result.affectedCount}</small></td>
      <td>${result.action}</td>
    `;
    resultTableBody.appendChild(row);
  });

  tableEmptyState.textContent = "";
}

function getRiskClass(risk) {
  if (risk === "CRITICAL") {
    return "risk-critical";
  }

  if (risk === "HIGH") {
    return "risk-high";
  }

  if (risk === "LOW") {
    return "risk-low";
  }

  return "risk-medium";
}

function resetDashboard() {
  rawInput.value = "";
  totalCount.textContent = "0";
  criticalCount.textContent = "0";
  highCount.textContent = "0";
  riskScore.textContent = "0";
  riskStatusText.textContent = "정상";
  riskStatusText.className = "risk-status normal";
  currentAnalysisResults = [];
  resultTableBody.innerHTML = "";
  tableEmptyState.textContent = "분석 결과가 없습니다.";

  riskChartPlaceholder.classList.remove("is-active");
  categoryChartPlaceholder.classList.remove("is-active");
  destroyCharts();

  setMessage("입력창과 분석 결과 영역을 초기화했습니다.");
}

async function copyAnalysisJson() {
  if (currentAnalysisResults.length === 0) {
    setMessage("복사할 분석 결과가 없습니다.", "error");
    return;
  }

  const jsonText = JSON.stringify(currentAnalysisResults, null, 2);

  try {
    await navigator.clipboard.writeText(jsonText);
    setMessage("분석 결과 JSON을 클립보드에 복사했습니다.");
  } catch (error) {
    copyTextWithFallback(jsonText);
  }
}

function copyTextWithFallback(text) {
  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.left = "-9999px";
  document.body.appendChild(textarea);
  textarea.select();

  try {
    const copied = document.execCommand("copy");
    setMessage(copied
      ? "분석 결과 JSON을 클립보드에 복사했습니다."
      : "브라우저 권한 제한으로 자동 복사하지 못했습니다. JSON 결과를 다시 확인해 주세요.",
      copied ? "default" : "error");
  } catch (error) {
    setMessage("브라우저 권한 제한으로 자동 복사하지 못했습니다. JSON 결과를 다시 확인해 주세요.", "error");
  } finally {
    document.body.removeChild(textarea);
  }
}

loadSampleButton.addEventListener("click", loadSampleData);
analyzeButton.addEventListener("click", runLocalDemoAnalysis);
aiAnalyzeButton.addEventListener("click", runAiAnalysis);
resetButton.addEventListener("click", resetDashboard);
saveApiKeyButton.addEventListener("click", saveApiKey);
deleteApiKeyButton.addEventListener("click", deleteApiKey);
copyJsonButton.addEventListener("click", copyAnalysisJson);
initializeApiKeyStatus();
