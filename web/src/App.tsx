// Client routes (PRD §5.7): login, enrollment, logout confirmation, signed
// out and error; later milestones add My passkeys and the lazily loaded
// admin. /sign-out and /signed-out are oidc.ConfirmLogoutPath and
// oidc.SignedOutPath.
import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import { Enroll } from "./pages/Enroll";
import { ErrorPage } from "./pages/ErrorPage";
import { Login } from "./pages/Login";
import { SignedOut } from "./pages/SignedOut";
import { SignOut } from "./pages/SignOut";

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Navigate to="/login" replace />} />
        <Route path="/login" element={<Login />} />
        <Route path="/enroll" element={<Enroll />} />
        <Route path="/sign-out" element={<SignOut />} />
        <Route path="/signed-out" element={<SignedOut />} />
        <Route path="/error" element={<ErrorPage />} />
        <Route path="*" element={<ErrorPage notFound />} />
      </Routes>
    </BrowserRouter>
  );
}
