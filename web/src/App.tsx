// Client routes (PRD §5.7): home (NAV §5.1), login, enrollment, logout
// confirmation, signed out, error, My passkeys and the admin (users,
// clients and roles, audit log). /sign-out and /signed-out are
// oidc.ConfirmLogoutPath and oidc.SignedOutPath.
// Passkey and admin routes load lazily, so the login route stays small
// (PRD §7).
import { lazy, Suspense } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router";
import { Enroll } from "./pages/Enroll";
import { ErrorPage } from "./pages/ErrorPage";
import { Home } from "./pages/Home";
import { Login } from "./pages/Login";
import { SignedOut } from "./pages/SignedOut";
import { SignOut } from "./pages/SignOut";

const SignedIn = lazy(() => import("./pages/SignedIn").then((m) => ({ default: m.SignedIn })));
const MyPasskeys = lazy(() => import("./pages/MyPasskeys").then((m) => ({ default: m.MyPasskeys })));
const Users = lazy(() => import("./pages/admin/Users").then((m) => ({ default: m.Users })));
const UserPage = lazy(() => import("./pages/admin/User").then((m) => ({ default: m.UserPage })));
const Clients = lazy(() => import("./pages/admin/Clients").then((m) => ({ default: m.Clients })));
const ClientPage = lazy(() => import("./pages/admin/Client").then((m) => ({ default: m.ClientPage })));
const Audit = lazy(() => import("./pages/admin/Audit").then((m) => ({ default: m.Audit })));

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/" element={<Home />} />
        <Route path="/login" element={<Login />} />
        <Route path="/enroll" element={<Enroll />} />
        {/* The signed-in pages share the top bar (NAV §5.2). */}
        <Route
          element={
            <Suspense>
              <SignedIn />
            </Suspense>
          }
        >
          <Route
            path="/passkeys"
            element={
              <Suspense>
                <MyPasskeys />
              </Suspense>
            }
          />
          <Route path="/admin" element={<Navigate to="/admin/users" replace />} />
          <Route
            path="/admin/users"
            element={
              <Suspense>
                <Users />
              </Suspense>
            }
          />
          <Route
            path="/admin/users/:sub"
            element={
              <Suspense>
                <UserPage />
              </Suspense>
            }
          />
          <Route
            path="/admin/clients"
            element={
              <Suspense>
                <Clients />
              </Suspense>
            }
          />
          <Route
            path="/admin/clients/:client"
            element={
              <Suspense>
                <ClientPage />
              </Suspense>
            }
          />
          <Route
            path="/admin/audit"
            element={
              <Suspense>
                <Audit />
              </Suspense>
            }
          />
        </Route>
        <Route path="/sign-out" element={<SignOut />} />
        <Route path="/signed-out" element={<SignedOut />} />
        <Route path="/error" element={<ErrorPage />} />
        <Route path="*" element={<ErrorPage notFound />} />
      </Routes>
    </BrowserRouter>
  );
}
