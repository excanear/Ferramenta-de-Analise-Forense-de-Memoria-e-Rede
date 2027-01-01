import { Channel, invoke } from '@tauri-apps/api/core';
import { getCurrentWindow } from '@tauri-apps/api/window';
import type { Form, ItemId, PackageInfo } from './collection';

export interface SystemInfo { elevated: boolean; host: string; user: string; version: string; documents: string }
export interface RecentCase { name: string; path: string; collectedAt: string; size: number; protection: string; signed: boolean; missing: boolean }
export type StepEvent = { event: 'step'; step: ItemId; state: 'start' | 'done' | 'failed' | 'skipped'; text: string | null; ms: number };

export const systemInfo = () => invoke<SystemInfo>('system_info');
export const relaunchElevated = () => invoke<void>('relaunch_elevated');
export const recentCases = () => invoke<RecentCase[]>('recent_cases');
export const forgetCase = (path: string) => invoke<void>('forget_case', { path });
export const revealCase = (path: string) => invoke<void>('reveal_case', { path });
export const chooseOutput = (suggested: string) => invoke<string | null>('choose_output', { suggested });
export const chooseCertificate = () => invoke<string | null>('choose_certificate');
export const cancelCollection = () => invoke<void>('cancel_collection');

/** Devolve null quando a pessoa cancelou. */
export function startCollection(form: Form, onStep: (event: StepEvent) => void) {
  const progress = new Channel<StepEvent>(onStep);
  const request = {
    name: form.name,
    output: form.output.trim(),
    overwrite: form.overwrite,
    items: form.items,
    protection: form.protection,
    password: form.protection === 'none' ? '' : form.password,
    certificate: form.sign ? form.certificate : null,
    certificatePassword: form.sign ? form.certificatePassword : '',
    openCopy: form.openCopy,
  };
  return invoke<PackageInfo | null>('start_collection', { request, progress });
}

export const appWindow = {
  minimize: () => getCurrentWindow().minimize(),
  toggleMaximize: () => getCurrentWindow().toggleMaximize(),
  close: () => getCurrentWindow().close(),
};
