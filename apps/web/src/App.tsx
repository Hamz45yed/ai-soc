import { Route, Routes } from "react-router-dom";
import { AppShell } from "./components/layout/AppShell";
import { AlertDetail } from "./pages/AlertDetail";
import { Alerts } from "./pages/Alerts";
import { Copilot } from "./pages/Copilot";
import { InvestigationDetail } from "./pages/InvestigationDetail";
import { Investigations } from "./pages/Investigations";
import { NotFound } from "./pages/NotFound";
import { Overview } from "./pages/Overview";
import { Wazuh } from "./pages/Wazuh";

export default function App() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<Overview />} />
        <Route path="alerts" element={<Alerts />} />
        <Route path="alerts/:id" element={<AlertDetail />} />
        <Route path="investigations" element={<Investigations />} />
        <Route path="investigations/:id" element={<InvestigationDetail />} />
        <Route path="copilot" element={<Copilot />} />
        <Route path="wazuh" element={<Wazuh />} />
        <Route path="*" element={<NotFound />} />
      </Route>
    </Routes>
  );
}
