import { useCallback, useEffect, useState } from 'react';
import type { AuthUser } from '../lib/api';
import {
  signOutFirebase,
  subscribeToUserAdminRole,
  subscribeToUserWallet,
} from '../lib/firebase';
import {
  dashboardPathForSection,
  getDashboardSectionById,
  resolveDashboardSectionFromPath,
  type DashboardSectionId,
} from '../lib/dashboardNav';
import type { RoutePath } from '../lib/validation';
import { DashboardSidebar } from '../components/dashboard/DashboardSidebar';
import { DashboardTopBar } from '../components/dashboard/DashboardTopBar';
import { DashboardContent } from '../components/dashboard/DashboardContent';

const THEME_STORAGE_KEY = 'rulf-theme';
const SIDEBAR_STORAGE_KEY = 'rulf-sidebar-collapsed';

interface DashboardShellProps {
  user: AuthUser;
  onUserUpdated: (user: AuthUser) => void;
  onSignedOut: () => void;
  onNavigateLegal: (path: Extract<RoutePath, '/auth/terms' | '/auth/tos'>) => void;
}

export function DashboardShell({
  user,
  onUserUpdated,
  onSignedOut,
  onNavigateLegal,
}: DashboardShellProps) {
  const [activeSection, setActiveSection] = useState<DashboardSectionId>(() =>
    resolveDashboardSectionFromPath(window.location.pathname)
  );
  const [sidebarCollapsed, setSidebarCollapsed] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem(SIDEBAR_STORAGE_KEY) === 'true';
    } catch {
      return false;
    }
  });
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    try {
      const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
      return saved === 'light' ? 'light' : 'dark';
    } catch {
      return 'dark';
    }
  });
  const [signingOut, setSigningOut] = useState(false);

  const [balance, setBalance] = useState(0);
  const [adminState, setAdminState] = useState<{
    checked: boolean;
    isAdmin: boolean;
  }>({ checked: false, isAdmin: false });

  useEffect(() => {
    return subscribeToUserWallet(user.id, (wallet) => {
      setBalance(wallet.balance);
    });
  }, [user.id]);

  useEffect(() => {
    setAdminState({ checked: false, isAdmin: false });
    return subscribeToUserAdminRole(user.id, setAdminState);
  }, [user.id]);

  useEffect(() => {
    if (adminState.checked && !adminState.isAdmin && activeSection === 'admin') {
      setActiveSection('home');
      if (window.location.pathname !== '/dashboard') {
        window.history.replaceState({}, '', '/dashboard');
      }
    }
  }, [adminState, activeSection]);

  // Wallet subscription updates balance automatically when redeem codes or admin edits settle
  const handleBalanceCredited = useCallback((_amount: number) => {}, []);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === 'dark') {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage errors in restricted iframes
    }
    return () => {
      root.classList.add('dark');
    };
  }, [theme]);

  useEffect(() => {
    const meta = getDashboardSectionById(activeSection);
    document.title = `${meta.subtitle} — rulf.pro`;
  }, [activeSection]);

  useEffect(() => {
    const onPopState = () => {
      setActiveSection(resolveDashboardSectionFromPath(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    if (!mobileMenuOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setMobileMenuOpen(false);
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [mobileMenuOpen]);

  const handleSelectSection = useCallback((section: DashboardSectionId) => {
    setActiveSection(section);
    const nextPath = dashboardPathForSection(section);
    if (window.location.pathname !== nextPath) {
      window.history.pushState({}, '', nextPath);
    }
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  const handleToggleSidebar = useCallback(() => {
    if (window.innerWidth < 1024) {
      setMobileMenuOpen((prev) => !prev);
      return;
    }
    setSidebarCollapsed((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem(SIDEBAR_STORAGE_KEY, String(next));
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  }, []);

  const handleToggleTheme = useCallback(() => {
    setTheme((prev) => (prev === 'dark' ? 'light' : 'dark'));
  }, []);

  const handleSignOut = useCallback(async () => {
    setSigningOut(true);
    try {
      await signOutFirebase();
      onSignedOut();
    } finally {
      setSigningOut(false);
    }
  }, [onSignedOut]);

  const currentMeta = getDashboardSectionById(activeSection);

  return (
    <div className="flex min-h-screen w-full bg-zinc-50 text-zinc-900 dark:bg-[#08080a] dark:text-zinc-100">
      <DashboardSidebar
        user={user}
        balance={balance}
        isAdmin={adminState.isAdmin}
        activeSection={activeSection}
        collapsed={sidebarCollapsed}
        mobileOpen={mobileMenuOpen}
        signingOut={signingOut}
        onSelectSection={handleSelectSection}
        onCloseMobile={() => setMobileMenuOpen(false)}
        onSignOut={handleSignOut}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <DashboardTopBar
          user={user}
          balance={balance}
          subtitle={currentMeta.subtitle}
          theme={theme}
          signingOut={signingOut}
          onToggleSidebar={handleToggleSidebar}
          onToggleTheme={handleToggleTheme}
          onSelectSection={handleSelectSection}
          onSignOut={handleSignOut}
        />

        <main className="flex-1 bg-zinc-50 dark:bg-[#08080a]">
          <DashboardContent
            user={user}
            balance={balance}
            isAdmin={adminState.isAdmin}
            theme={theme}
            activeSection={activeSection}
            onSelectSection={handleSelectSection}
            onNavigateLegal={onNavigateLegal}
            onUserUpdated={onUserUpdated}
            onBalanceCredited={handleBalanceCredited}
            onSignedOut={onSignedOut}
          />
        </main>
      </div>
    </div>
  );
}
