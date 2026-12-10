// Application state

let flows = [];
let captureTimer = null;
let remainingTime = 0;
let loading = false;
let monitoring = false;
let activeSessionId = null;
let monitoringRun = 0;
// HTML elements

const interfaceSelect = document.getElementById("interface");
const durationInput = document.getElementById("duration");
const startBtn = document.getElementById("start-btn");
const stopBtn = document.getElementById("stop-btn");
const systemStatus = document.getElementById("system-status");
const resultsBody = document.getElementById("results-body");
const resultFilter = document.getElementById("result-filter");
const exportBtn = document.getElementById("export-btn");

// Retrieve data from Flask

async function fetchData(endpoint) {
  const response = await fetch(endpoint);

  if (!response.ok) {
    throw new Error(`HTTP error: ${response.status}`);
  }

  return await response.json();
}

// Load available database sessions

async function loadSessions() {
  startBtn.disabled = true;

  try {
    const sessions = await fetchData("/api/sessions");

    interfaceSelect.replaceChildren(new Option("Select session", ""));

    sessions.forEach((session) => {
      const option = document.createElement("option");

      option.value = session.session_id;

      option.textContent =
        `Session ${session.session_id} — ` +
        `${session.interface} (${session.status})`;

      interfaceSelect.appendChild(option);
    });

    interfaceSelect.disabled = false;

    systemStatus.textContent = sessions.length
      ? "Ready"
      : "Waiting for live capture";

    startBtn.disabled = sessions.length === 0;
  } catch (error) {
    systemStatus.textContent = "Database Connection Error";
    console.error(error);
  }
}

// Update statistics

function updateStatistics() {
  const total = flows.length;

  const normal = flows.filter((flow) => flow.prediction === "Normal").length;

  const malicious = flows.filter(
    (flow) => flow.prediction === "Malicious",
  ).length;

  const classified = normal + malicious;
  const unclassified = total - classified;

  const ratio =
    classified > 0 ? ((malicious / classified) * 100).toFixed(2) + "%" : "N/A";

  document.getElementById("total-flows").textContent = total;
  document.getElementById("normal-flows").textContent = normal;
  document.getElementById("malicious-flows").textContent = malicious;

  document.getElementById("unclassified-flows").textContent = unclassified;

  document.getElementById("malicious-ratio").textContent = ratio;
}

// Update results table

function updateTable() {
  const filter = resultFilter.value;

  const filteredFlows = flows.filter(
    (flow) =>
      filter === "all" ||
      (flow.prediction || "Unclassified").toLowerCase() === filter,
  );

  resultsBody.replaceChildren();

  if (filteredFlows.length === 0) {
    const row = resultsBody.insertRow();
    const cell = row.insertCell();

    cell.colSpan = 7;
    cell.textContent = "No matching flows.";

    return;
  }

  // Display the latest 100 matching records

  filteredFlows
    .slice(-100)
    .reverse()
    .forEach((flow) => {
      const row = resultsBody.insertRow();

      const values = [
        flow.timestamp,
        flow.source_ip,
        flow.source_port,
        flow.destination_ip,
        flow.destination_port,
        flow.protocol,
      ];

      values.forEach((value) => {
        row.insertCell().textContent = value ?? "N/A";
      });

      const prediction = flow.prediction || "Unclassified";

      const predictionCell = row.insertCell();
      const badge = document.createElement("span");

      badge.className = "result-" + prediction.toLowerCase();
      badge.textContent = prediction;

      predictionCell.appendChild(badge);
    });
}

async function startCapture() {
  if (monitoring || loading) return;

  const sessionId = interfaceSelect.value;
  const duration = Number(durationInput.value);

  if (!sessionId) {
    alert("Please select a capture session.");
    return;
  }

  if (!Number.isInteger(duration) || duration < 1 || duration > 300) {
    alert("Enter a duration between 1 and 300 seconds.");
    return;
  }

  monitoring = true;
  activeSessionId = sessionId;

  const run = ++monitoringRun;
  const startedAt = Date.now();

  flows = [];
  remainingTime = duration;

  startBtn.disabled = true;
  stopBtn.disabled = false;
  interfaceSelect.disabled = true;
  durationInput.disabled = true;

  resetCharts();
  updateStatistics();
  updateTable();

  systemStatus.style.color = "#22c55e";
  systemStatus.textContent = "Live Monitoring";

  async function pollFlows() {
    if (!monitoring || run !== monitoringRun) return;

    try {
      const records = await fetchData(`/api/flows/${sessionId}`);

      if (!monitoring || run !== monitoringRun) return;

      flows = records;

      updateStatistics();
      updateTable();

      const elapsed = Math.floor((Date.now() - startedAt) / 1000);

      remainingTime = Math.max(0, duration - elapsed);

      updateCharts(elapsed);

      systemStatus.textContent = `Live Monitoring — ${remainingTime}s remaining`;

      if (remainingTime <= 0) {
        stopCapture("Completed");
        return;
      }

      captureTimer = setTimeout(pollFlows, 1000);
    } catch (error) {
      if (run !== monitoringRun) return;

      console.error(error);
      stopCapture("Connection Error");
    }
  }

  await pollFlows();
}

function stopCapture(reason = "Stopped") {
  monitoring = false;
  monitoringRun++;

  clearTimeout(captureTimer);
  captureTimer = null;

  startBtn.disabled = false;
  stopBtn.disabled = true;
  interfaceSelect.disabled = false;
  durationInput.disabled = false;

  systemStatus.textContent = `Monitoring — ${reason}`;
  systemStatus.style.color = "#f59e0b";
}

// Export CSV

function exportCSV() {
  if (flows.length === 0) {
    alert("No flows available to export.");
    return;
  }

  const headers = [
    "Timestamp",
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Actual Label",
    "Prediction",
    "Data Mode",
  ];

  const rows = flows.map((flow) => [
    flow.timestamp,
    flow.source_ip,
    flow.source_port,
    flow.destination_ip,
    flow.destination_port,
    flow.protocol,
    flow.actual_label,
    flow.prediction || "Unclassified",
    "Live ",
  ]);

  const csv = [headers, ...rows]
    .map((row) =>
      row
        .map((value) => '"' + String(value ?? "").replace(/"/g, '""') + '"')
        .join(","),
    )
    .join("\n");

  const blob = new Blob([csv], {
    type: "text/csv;charset=utf-8;",
  });

  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = url;
  link.download = "netguard_results.csv";

  document.body.appendChild(link);
  link.click();
  link.remove();

  URL.revokeObjectURL(url);
}

// Event listeners
// Update charts

function updateCharts(elapsedTime) {
  const normal = flows.filter((flow) => flow.prediction === "Normal").length;

  const malicious = flows.filter(
    (flow) => flow.prediction === "Malicious",
  ).length;

  const unclassified = flows.length - normal - malicious;

  trafficChart.data.labels.push(elapsedTime);
  trafficChart.data.datasets[0].data.push(flows.length);

  trafficChart.update();

  distributionChart.data.datasets[0].data = [normal, malicious, unclassified];

  distributionChart.update();
}

function resetCharts() {
  trafficChart.data.labels = [0];
  trafficChart.data.datasets[0].data = [0];

  distributionChart.data.datasets[0].data = [0, 0, 0];

  trafficChart.update();
  distributionChart.update();
}
// Traffic activity chart

const trafficChart = new Chart(document.getElementById("traffic-chart"), {
  type: "line",

  data: {
    labels: [],
    datasets: [
      {
        label: "Total Flows",
        data: [],
        borderColor: "#f59e0b",
        backgroundColor: "rgba(245,158,11,0.1)",
        fill: true,
        tension: 0.3,
        pointRadius: 2,
      },
    ],
  },

  options: {
    responsive: true,
    animation: false,

    plugins: {
      legend: {
        labels: {
          color: "#94a3b8",
        },
      },
    },

    scales: {
      x: {
        ticks: { color: "#94a3b8" },
        grid: { color: "#243249" },
        title: {
          display: true,
          text: "Elapsed time (seconds)",
          color: "#94a3b8",
        },
      },

      y: {
        beginAtZero: true,
        ticks: { color: "#94a3b8" },
        grid: { color: "#243249" },
      },
    },
  },
});

// Traffic distribution chart

const distributionChart = new Chart(
  document.getElementById("distribution-chart"),
  {
    type: "doughnut",

    data: {
      labels: ["Normal", "Malicious", "Unclassified"],

      datasets: [
        {
          data: [0, 0, 0],

          backgroundColor: ["#22c55e", "#ef4444", "#64748b"],

          borderWidth: 0,
        },
      ],
    },

    options: {
      responsive: true,
      animation: false,
      cutout: "70%",

      plugins: {
        legend: {
          position: "bottom",
          labels: {
            color: "#94a3b8",
          },
        },
      },
    },
  },
);

startBtn.addEventListener("click", startCapture);

stopBtn.addEventListener("click", () => stopCapture());

resultFilter.addEventListener("change", updateTable);

exportBtn.addEventListener("click", exportCSV);

// Initialize dashboard

loadSessions();
updateStatistics();
