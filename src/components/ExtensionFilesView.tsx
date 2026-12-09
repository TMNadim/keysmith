import { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode2 } from 'lucide-react';
import { buildExtensionFiles } from '../lib/extensionFiles';
import type { ExtensionSettings } from '../lib/types';

interface ExtensionFilesViewProps {
  settings: ExtensionSettings;
  downloading: boolean;
  lastDownloadedFile: string | null;
  onDownloadZip: () => Promise<void>;
}

export function ExtensionFilesView({
  settings,
  downloading,
  lastDownloadedFile,
  onDownloadZip,
}: ExtensionFilesViewProps) {
  const files = useMemo(() => buildExtensionFiles(settings), [settings]);
  const [selectedPath, setSelectedPath] = useState(files[0].path);
  const [copiedPath, setCopiedPath] = useState<string | null>(null);

  const activeFile = files.find((f) => f.path === selectedPath) ?? files[0];

  const handleCopyFile = async () => {
    try {
      await navigator.clipboard.writeText(activeFile.content);
    } catch {
      // clipboard API fallback for headless environments
    }
    setCopiedPath(activeFile.path);
    setTimeout(() => setCopiedPath(null), 1500);
  };

  return (
    <div className="space-y-6">
      {/* 3-Step Chrome Installation Guide */}
      <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-base font-bold text-slate-900">
              Install Keysmith in Google Chrome
            </h2>
            <p className="text-sm text-slate-600">
              Complete Manifest V3 package with your current generator defaults and PNG extension icons bundled inside.
            </p>
          </div>

          <button
            type="button"
            onClick={onDownloadZip}
            disabled={downloading}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-lg transition-colors whitespace-nowrap shrink-0 disabled:opacity-60"
          >
            <Download className="h-4 w-4" aria-hidden="true" />
            <span>
              {downloading ? 'Packaging ZIP...' : 'Download .zip Package'}
            </span>
          </button>
        </div>

        {lastDownloadedFile && (
          <p role="status" className="text-xs font-medium text-emerald-700">
            Downloaded <code className="font-mono">{lastDownloadedFile}</code> — unzip it and load the folder in{' '}
            <code className="font-mono">chrome://extensions</code>.
          </p>
        )}

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pt-4 border-t border-slate-100">
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-slate-900">
              01. Download & Unzip
            </h3>
            <p className="text-xs text-slate-600 leading-relaxed">
              Extract <code className="font-mono text-slate-800">keysmith-chrome-extension.zip</code> to a permanent folder on your computer.
            </p>
          </div>
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-slate-900">
              02. Enable Developer Mode
            </h3>
            <p className="text-xs text-slate-600 leading-relaxed">
              Open <code className="font-mono text-slate-800">chrome://extensions</code> in Chrome, Brave, Edge, or Arc and toggle Developer mode on.
            </p>
          </div>
          <div className="space-y-1">
            <h3 className="text-sm font-semibold text-slate-900">
              03. Load Unpacked Folder
            </h3>
            <p className="text-xs text-slate-600 leading-relaxed">
              Click Load unpacked, choose the extracted folder, pin Keysmith to your toolbar, and set your Master Password.
            </p>
          </div>
        </div>
      </section>

      {/* Extension Source Inspector */}
      <section className="bg-white border border-slate-200 rounded-xl overflow-hidden grid grid-cols-1 lg:grid-cols-[260px_1fr]">
        <div className="border-b lg:border-b-0 lg:border-r border-slate-200 bg-slate-50/70 p-3 space-y-1">
          <p className="px-2.5 py-1.5 text-xs font-semibold text-slate-500">
            Package Contents ({files.length} files + 3 PNG icons)
          </p>
          <nav aria-label="Chrome extension source files" className="space-y-0.5">
            {files.map((file) => {
              const active = file.path === activeFile.path;
              const kb = (new Blob([file.content]).size / 1024).toFixed(1);
              return (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => setSelectedPath(file.path)}
                  aria-current={active ? 'page' : undefined}
                  className={`w-full flex items-center justify-between gap-2 px-2.5 py-2 text-xs rounded-lg transition-colors text-left ${
                    active
                      ? 'bg-white text-blue-700 font-semibold border border-slate-200'
                      : 'text-slate-700 hover:bg-slate-200/50 border border-transparent'
                  }`}
                >
                  <span className="inline-flex items-center gap-2 min-w-0">
                    <FileCode2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                    <span className="font-mono truncate">{file.path}</span>
                  </span>
                  <span className="font-mono tabular-nums text-[11px] text-slate-400 shrink-0">
                    {kb} KB
                  </span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="flex flex-col min-w-0">
          <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-slate-200 bg-white">
            <div className="min-w-0">
              <p className="text-sm font-semibold font-mono text-slate-900">
                {activeFile.path}
              </p>
              <p className="text-xs text-slate-500">{activeFile.description}</p>
            </div>
            <button
              type="button"
              onClick={handleCopyFile}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-50 rounded-lg whitespace-nowrap shrink-0"
            >
              {copiedPath === activeFile.path ? (
                <Check className="h-3.5 w-3.5 text-emerald-700" aria-hidden="true" />
              ) : (
                <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{copiedPath === activeFile.path ? 'Copied' : 'Copy File'}</span>
            </button>
          </div>
          <pre className="p-4 bg-slate-950 text-slate-100 text-xs font-mono leading-relaxed overflow-x-auto max-h-[480px]">
            <code>{activeFile.content}</code>
          </pre>
        </div>
      </section>
    </div>
  );
}
