import React from 'react';
import { AuthModal } from './components/AuthModal';
import { CalculatorsView } from './components/CalculatorsView';
import { DashboardView } from './components/DashboardView';
import { MindSpaceView } from './components/MindSpaceView';
import { MusicHubView } from './components/MusicHubView';
import { ProductivityView } from './components/ProductivityView';
import { SettingsView } from './components/SettingsView';
import { ShellLayout } from './components/ShellLayout';
import { StudyZoneView } from './components/StudyZoneView';
import { TimetableView } from './components/TimetableView';
import { WeatherView } from './components/WeatherView';
import { StudyverseProvider, useStudyverse } from './context/StudyverseContext';

function StudyverseWorkspace() {
  const { activeSection } = useStudyverse();

  return (
    <>
      <ShellLayout>
        {activeSection === 'dashboard' && <DashboardView />}
        {activeSection === 'timetable' && <TimetableView />}
        {activeSection === 'study' && <StudyZoneView />}
        {activeSection === 'productivity' && <ProductivityView />}
        {activeSection === 'music' && <MusicHubView />}
        {activeSection === 'mindspace' && <MindSpaceView />}
        {activeSection === 'calculators' && <CalculatorsView />}
        {activeSection === 'weather' && <WeatherView />}
        {activeSection === 'settings' && <SettingsView />}
      </ShellLayout>
      <AuthModal />
    </>
  );
}

export default function App() {
  return (
    <StudyverseProvider>
      <StudyverseWorkspace />
    </StudyverseProvider>
  );
}
