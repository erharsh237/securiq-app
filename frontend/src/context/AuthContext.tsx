import React, { createContext, useContext, useEffect, useState } from 'react';
import type { Session, User } from '@supabase/supabase-js';
import { apiRequest, getSupabaseClient, isSupabaseFrontendConfigured } from '../api/client';

export interface OrganizationSummary {
  id: string;
  name: string;
  slug: string;
  plan_tier: 'free' | 'seed' | 'scale';
  role: 'owner' | 'admin' | 'member';
}

interface AuthContextValue {
  user: User | null;
  session: Session | null;
  accessToken: string | null;
  loading: boolean;
  organizations: OrganizationSummary[];
  activeOrg: OrganizationSummary | null;
  selectOrg: (orgId: string) => void;
  refreshOrganizations: () => Promise<void>;
  createOrganization: (name: string) => Promise<OrganizationSummary>;
  signInWithOAuth: (provider: 'google' | 'github') => Promise<void>;
  signOut: () => Promise<void>;
  supabaseConfigured: boolean;
}

const AuthContext = createContext<AuthContextValue | null>(null);
const ACTIVE_ORG_KEY = 'securiq-app-active-org';

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [session, setSession] = useState<Session | null>(null);
  const [loading, setLoading] = useState(true);
  const [organizations, setOrganizations] = useState<OrganizationSummary[]>([]);
  const [activeOrgId, setActiveOrgId] = useState<string | null>(() => {
    try {
      return window.localStorage.getItem(ACTIVE_ORG_KEY);
    } catch {
      return null;
    }
  });

  const supabase = getSupabaseClient();

  const refreshOrganizations = async (tokenOverride?: string | null) => {
    const token = tokenOverride ?? session?.access_token ?? null;
    if (!token) {
      setOrganizations([]);
      return;
    }
    try {
      const resp = await apiRequest<{
        organizations: Array<{
          role: 'owner' | 'admin' | 'member';
          organizations: {
            id: string;
            name: string;
            slug: string;
            plan_tier: 'free' | 'seed' | 'scale';
          };
        }>;
      }>('/api/organizations', { token });

      const mapped = (resp.organizations || [])
        .filter((m) => Boolean(m.organizations))
        .map((m) => ({
          ...m.organizations,
          role: m.role,
        }));
      setOrganizations(mapped);
      if (mapped.length > 0 && !mapped.some((o) => o.id === activeOrgId)) {
        setActiveOrgId(mapped[0].id);
        try {
          window.localStorage.setItem(ACTIVE_ORG_KEY, mapped[0].id);
        } catch {
          // Ignore
        }
      }
    } catch {
      // Backend might be offline during isolated frontend preview
    }
  };

  useEffect(() => {
    if (!supabase) {
      setLoading(false);
      return;
    }

    supabase.auth.getSession().then(({ data }) => {
      setSession(data.session);
      setLoading(false);
      if (data.session?.access_token) {
        refreshOrganizations(data.session.access_token);
      }
    });

    const { data: sub } = supabase.auth.onAuthStateChange((_event, nextSession) => {
      setSession(nextSession);
      if (nextSession?.access_token) {
        refreshOrganizations(nextSession.access_token);
      } else {
        setOrganizations([]);
      }
    });

    return () => {
      sub.subscription.unsubscribe();
    };
  }, []);

  const selectOrg = (orgId: string) => {
    setActiveOrgId(orgId);
    try {
      window.localStorage.setItem(ACTIVE_ORG_KEY, orgId);
    } catch {
      // Ignore
    }
  };

  const createOrganization = async (name: string) => {
    const resp = await apiRequest<{
      organization: {
        id: string;
        name: string;
        slug: string;
        plan_tier: 'free' | 'seed' | 'scale';
      };
    }>('/api/organizations', {
      method: 'POST',
      token: session?.access_token,
      body: { name },
    });
    const created: OrganizationSummary = { ...resp.organization, role: 'owner' };
    setOrganizations((prev) => [...prev, created]);
    selectOrg(created.id);
    return created;
  };

  const signInWithOAuth = async (provider: 'google' | 'github') => {
    if (!supabase) {
      throw new Error('Supabase Auth is not configured in frontend/.env.');
    }
    await supabase.auth.signInWithOAuth({
      provider,
      options: {
        redirectTo: `${window.location.origin}/onboarding`,
      },
    });
  };

  const signOut = async () => {
    if (supabase) {
      await supabase.auth.signOut();
    }
    setSession(null);
    setOrganizations([]);
  };

  const activeOrg =
    organizations.find((o) => o.id === activeOrgId) || organizations[0] || null;

  return (
    <AuthContext.Provider
      value={{
        user: session?.user ?? null,
        session,
        accessToken: session?.access_token ?? null,
        loading,
        organizations,
        activeOrg,
        selectOrg,
        refreshOrganizations: () => refreshOrganizations(),
        createOrganization,
        signInWithOAuth,
        signOut,
        supabaseConfigured: isSupabaseFrontendConfigured,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider.');
  }
  return ctx;
}
