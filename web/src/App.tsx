// Client routes (PRD §5.7). M1 has the login, enrollment and error pages;
// later milestones add logout, My passkeys and the lazily loaded admin.
import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import { Enroll } from "./pages/Enroll";
import { ErrorPage } from "./pages/ErrorPage";
import { Login } from "./pages/Login";

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Navigate to="/login" replace />} />
        <Route path="/login" element={<Login />} />
        <Route path="/enroll" element={<Enroll />} />
        <Route path="/error" element={<ErrorPage />} />
        <Route path="*" element={<ErrorPage notFound />} />
      </Routes>
    </BrowserRouter>
  );
}
