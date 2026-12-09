import React, { useState, useEffect } from 'react';
import { FileText, Search, FolderOpen } from 'lucide-react';

interface CorpusFileEntry {
  path: string;
  name: string;
  category: string;
  sizeBytes: number;
  ext: string;
}

interface ResearchCorpusViewProps {
  initialFilePath?: string;
}

export const ResearchCorpusView: React.FC<ResearchCorpusViewProps> = ({ initialFilePath }) => {
  const [files, setFiles] = useState<CorpusFileEntry[]>([]);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedCategory, setSelectedCategory] = useState<string>('ALL');
  const [activeFilePath, setActiveFilePath] = useState<string>(
    initialFilePath || '/deep-research-report.md'
  );
  const [fileContent, setFileContent] = useState<string>('');
  const [fileMeta, setFileMeta] = useState<{ lines: number; sizeBytes: number } | null>(null);
  const [isLoadingFile, setIsLoadingFile] = useState<boolean>(false);

  useEffect(() => {
    fetch('/api/corpus')
      .then((r) => r.json())
      .then((data) => {
        if (data.files) {
          setFiles(data.files);
        }
      });
  }, []);

  useEffect(() => {
    if (initialFilePath) {
      setActiveFilePath(initialFilePath);
    }
  }, [initialFilePath]);

  useEffect(() => {
    if (!activeFilePath) return;
    setIsLoadingFile(true);
    fetch(`/api/corpus/file?path=${encodeURIComponent(activeFilePath)}`)
      .then((r) => r.json())
      .then((data) => {
        if (data.content !== undefined) {
          setFileContent(data.content);
          setFileMeta({ lines: data.lines, sizeBytes: data.sizeBytes });
        } else {
          setFileContent(`Unable to load ${activeFilePath}`);
        }
      })
      .finally(() => setIsLoadingFile(false));
  }, [activeFilePath]);

  const categories = ['ALL', ...Array.from(new Set(files.map((f) => f.category)))];

  const filteredFiles = files.filter((f) => {
    const matchesCat = selectedCategory === 'ALL' || f.category === selectedCategory;
    const matchesQuery =
      !searchQuery ||
      f.path.toLowerCase().includes(searchQuery.toLowerCase()) ||
      f.category.toLowerCase().includes(searchQuery.toLowerCase());
    return matchesCat && matchesQuery;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <div className="text-xs font-mono text-sky-400">
            Complete Repository Reader · {files.length} Research &amp; Code Artifacts Indexed
          </div>
          <h1 className="text-2xl sm:text-3xl font-bold text-slate-50 mt-1">
            {files.length}-File Research Corpus &amp; Source Artifact Inspector
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Browse and inspect every Markdown report, eBPF C datapath program, Python falsification
            harness, Envoy YAML config, and JSON benchmark dataset directly from your workspace.
          </p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left Sidebar: File Filter & Tree */}
        <div className="lg:col-span-4 border border-slate-800 bg-slate-900/40 rounded-xl p-4 space-y-4">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              aria-label="Search repository files"
              placeholder={`Filter ${files.length} files (.md, .bpf.c, .py, .json)...`}
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              className="w-full pl-9 pr-3 py-2 text-xs bg-slate-950 border border-slate-800 rounded-lg text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-sky-500"
            />
          </div>

          <div className="space-y-1">
            <label htmlFor="category-filter" className="block text-[11px] font-mono text-slate-400">
              Filter by Research Phase
            </label>
            <select
              id="category-filter"
              value={selectedCategory}
              onChange={(e) => setSelectedCategory(e.target.value)}
              className="w-full px-2.5 py-1.5 text-xs bg-slate-950 border border-slate-800 rounded-lg text-slate-200"
            >
              {categories.map((cat) => (
                <option key={cat} value={cat}>
                  {cat === 'ALL' ? `All Phases & Directories (${files.length})` : cat}
                </option>
              ))}
            </select>
          </div>

          <div className="divide-y divide-slate-800/60 max-h-[560px] overflow-y-auto pr-1">
            {filteredFiles.map((file) => {
              const isSelected = file.path === activeFilePath;
              return (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => setActiveFilePath(file.path)}
                  className={`w-full text-left py-2.5 px-3 rounded-lg transition-colors flex items-start justify-between gap-2 cursor-pointer ${
                    isSelected
                      ? 'bg-sky-500/15 text-sky-300 font-semibold'
                      : 'text-slate-300 hover:bg-slate-800/50'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="text-xs font-mono truncate flex items-center gap-1.5">
                      <FileText className="w-3.5 h-3.5 shrink-0 text-sky-400" />
                      <span className="truncate">{file.name}</span>
                    </div>
                    <div className="text-[11px] text-slate-400 truncate mt-0.5">{file.path}</div>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400 shrink-0 tabular-nums">
                    {(file.sizeBytes / 1024).toFixed(1)} KB
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {/* Right: File Contents Viewer */}
        <div className="lg:col-span-8 border border-slate-800 bg-slate-900/30 rounded-xl overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-800 bg-slate-950/70 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-mono text-sky-300">
              <FolderOpen className="w-4 h-4 text-sky-400 shrink-0" />
              <span>{activeFilePath}</span>
            </div>
            {fileMeta && (
              <div className="text-xs font-mono text-slate-400 tabular-nums">
                {fileMeta.lines.toLocaleString()} lines · {(fileMeta.sizeBytes / 1024).toFixed(1)} KB
              </div>
            )}
          </div>

          <div className="p-5 bg-slate-950/90 max-h-[640px] overflow-y-auto">
            {isLoadingFile ? (
              <div className="py-12 text-center text-xs font-mono text-slate-400">
                Loading {activeFilePath}...
              </div>
            ) : (
              <pre className="text-xs font-mono text-slate-200 whitespace-pre-wrap leading-relaxed">
                {fileContent}
              </pre>
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
