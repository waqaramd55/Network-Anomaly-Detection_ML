import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import Layout from "./components/Layout";
import { LiveProvider } from "./lib/live";
import Overview from "./pages/Overview";
import Placeholder from "./pages/Placeholder";

export default function App() {
  return (
    <LiveProvider>
      <BrowserRouter>
        <Routes>
          <Route element={<Layout />}>
            <Route index element={<Overview />} />
            <Route path="traffic" element={<Placeholder title="Live Traffic" text="Traffic charts, top talkers and a searchable flow explorer." />} />
            <Route path="alerts" element={<Placeholder title="Alerts" text="Alert triage with SHAP explanations of every verdict." />} />
            <Route path="analyzer" element={<Placeholder title="PCAP Analyzer" text="Upload a capture file and get a full report." />} />
            <Route path="model" element={<Placeholder title="Model Lab" text="Training results, confusion matrix, ablation study and feature importance." />} />
            <Route path="settings" element={<Placeholder title="Settings" text="Model choice, anomaly threshold and capture timeouts." />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </LiveProvider>
  );
}
