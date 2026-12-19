import { useState } from 'react';
import { ArrowUpRight } from 'lucide-react';
import { DIRECTORY_SITES, SITE_CATEGORIES, type SiteCategory } from '../data/sitesData';

interface SiteDirectorySectionProps {
  formAction: string;
  mode: 'strict' | 'interactive';
}

export function SiteDirectorySection({ formAction, mode }: SiteDirectorySectionProps) {
  const [selectedCategory, setSelectedCategory] = useState<SiteCategory>('All');

  const filtered =
    selectedCategory === 'All'
      ? DIRECTORY_SITES
      : DIRECTORY_SITES.filter((site) => site.category === selectedCategory);

  return (
    <section id="sites" className="py-16 border-t border-neutral-200">
      <div className="max-w-4xl mx-auto px-5">
        <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 mb-6">
          <div>
            <h2 className="font-display text-xl font-semibold tracking-tight text-neutral-950 mb-1.5">
              Sites
            </h2>
            <p className="text-sm text-neutral-500">
              Public sites tested to load cleanly through the server relay.
            </p>
          </div>

          <div
            role="tablist"
            aria-label="Filter public sites by category"
            className="flex flex-wrap items-center gap-4 text-xs"
          >
            {SITE_CATEGORIES.map((category) => {
              const active = selectedCategory === category;
              return (
                <button
                  key={category}
                  type="button"
                  role="tab"
                  aria-selected={active}
                  onClick={() => setSelectedCategory(category)}
                  className={`pb-0.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer border-b ${
                    active
                      ? 'text-neutral-950 border-neutral-950 font-medium'
                      : 'text-neutral-500 border-transparent hover:text-neutral-900'
                  }`}
                >
                  {category}
                </button>
              );
            })}
          </div>
        </div>

        <div className="divide-y divide-neutral-200 border-t border-b border-neutral-200">
          {filtered.map((site) => (
            <form key={site.id} action={formAction} method="POST" className="block">
              <input type="hidden" name="q" value={site.url} />
              <input type="hidden" name="mode" value={mode} />
              <button
                type="submit"
                className="w-full py-3.5 text-left flex items-center justify-between gap-4 group cursor-pointer"
              >
                <div className="min-w-0 flex flex-col sm:flex-row sm:items-baseline gap-x-3 gap-y-0.5">
                  <span className="text-sm font-medium text-neutral-900 group-hover:text-[#0B5FFF] transition-colors">
                    {site.name}
                  </span>
                  <span className="text-xs font-mono text-neutral-400 truncate">
                    {site.domain}
                  </span>
                </div>
                <div className="flex items-center gap-3 shrink-0">
                  <span className="hidden sm:inline text-xs text-neutral-400">
                    {site.category}
                  </span>
                  <ArrowUpRight className="w-4 h-4 text-neutral-400 group-hover:text-[#0B5FFF] transition-colors" />
                </div>
              </button>
            </form>
          ))}
        </div>
      </div>
    </section>
  );
}
