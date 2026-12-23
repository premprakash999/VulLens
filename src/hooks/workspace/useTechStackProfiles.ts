import { useCallback, useMemo, useState } from 'react';
import { DEFAULT_TECH_STACK_PROFILES } from '@/src/data/radar-snapshot';
import type { TechStackProfile } from '@/src/types/vulnlens';

/** Built-in plus custom tech-stack profiles and the currently selected profile. */
export function useTechStackProfiles() {
  const [customProfiles, setCustomProfiles] = useState<TechStackProfile[]>([]);
  const [activeProfileId, setActiveProfileId] = useState<string>('profile-all');

  const allProfiles = useMemo(
    () => [...DEFAULT_TECH_STACK_PROFILES, ...customProfiles],
    [customProfiles]
  );

  const activeProfile = useMemo(
    () => allProfiles.find((p) => p.id === activeProfileId) || allProfiles[0],
    [allProfiles, activeProfileId]
  );

  const handleCreateProfile = useCallback((profile: TechStackProfile) => {
    setCustomProfiles((prev) => [...prev, profile]);
  }, []);

  const handleDeleteProfile = useCallback(
    (id: string) => {
      setCustomProfiles((prev) => prev.filter((p) => p.id !== id));
      if (activeProfileId === id) setActiveProfileId('profile-all');
    },
    [activeProfileId]
  );

  return {
    customProfiles,
    setCustomProfiles,
    activeProfileId,
    setActiveProfileId,
    allProfiles,
    activeProfile,
    handleCreateProfile,
    handleDeleteProfile,
  };
}
