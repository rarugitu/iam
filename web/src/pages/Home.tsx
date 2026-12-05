// / is home (NAV §5.1): My passkeys for a signed-in user, the login page
// for everyone else. It replaces itself in the history, so Back doesn't
// return here. If iam can't be asked, the login page says why.
import { useEffect } from "react";
import { useNavigate } from "react-router";
import { currentUser } from "../me";

export function Home() {
  const navigate = useNavigate();
  useEffect(() => {
    let live = true;
    currentUser()
      .catch(() => undefined)
      .then((me) => {
        if (live) navigate(me ? "/passkeys" : "/login", { replace: true });
      });
    return () => {
      live = false;
    };
  }, [navigate]);
  return null;
}
