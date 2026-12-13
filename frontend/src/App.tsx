import { useEffect } from "react";
import { BrowserRouter, Navigate, Route, Routes, useLocation } from "react-router-dom";
import Layout from "./components/Layout";
import { LiveProvider } from "./lib/live";
import Alerts from "./pages/Alerts";
import Lab from "./pages/Lab";
import Model from "./pages/Model";
import Overview from "./pages/Overview";
import Recordings from "./pages/Recordings";
import Settings from "./pages/Settings";
import Traffic from "./pages/Traffic";

const TITLES: Record<string, string> = {
  "/traffic": "Traffic", "/lab": "Attack lab", "/alerts": "Alerts", "/recordings": "Recordings", "/model": "Model", "/settings": "Settings",
};

/** On every page change: scroll to the top and name the browser tab. */
function PageEffects() {
  const { pathname } = useLocation();
  useEffect(() => {
    window.scrollTo(0, 0);
    document.title = TITLES[pathname] ? `${TITLES[pathname]} · FlowSentinel` : "FlowSentinel";
  }, [pathname]);
  return null;
}

export default function App() {
  return (
    <LiveProvider>
      <BrowserRouter>
        <PageEffects />
        <Routes>
          <Route element={<Layout />}>
            <Route index element={<Overview />} />
            <Route path="traffic" element={<Traffic />} />
            <Route path="alerts" element={<Alerts />} />
            <Route path="lab" element={<Lab />} />
            <Route path="recordings" element={<Recordings />} />
            <Route path="model" element={<Model />} />
            <Route path="settings" element={<Settings />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </BrowserRouter>
    </LiveProvider>
  );
}
