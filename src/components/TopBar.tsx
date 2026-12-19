interface TopBarProps {
  onLaunchDefault: () => void;
  onGoHome: () => void;
}

export function TopBar({ onLaunchDefault, onGoHome }: TopBarProps) {
  const scrollTo = (id: string) => {
    document.getElementById(id)?.scrollIntoView({ behavior: 'smooth' });
  };

  return (
    <header className="sticky top-0 z-40 bg-[#FAFAFA]/95 backdrop-blur-sm border-b border-neutral-200">
      <div className="max-w-4xl mx-auto px-5 h-14 flex items-center justify-between gap-6">
        <button
          type="button"
          onClick={onGoHome}
          className="font-display text-base font-semibold tracking-tight text-neutral-950 whitespace-nowrap shrink-0 cursor-pointer hover:text-[#0B5FFF] transition-colors"
        >
          TrickyBird
        </button>

        <nav
          aria-label="Primary"
          className="hidden sm:flex items-center gap-6 text-sm text-neutral-500"
        >
          <button
            type="button"
            onClick={() => scrollTo('how-it-works')}
            className="hover:text-neutral-950 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            How
          </button>
          <button
            type="button"
            onClick={() => scrollTo('proof')}
            className="hover:text-neutral-950 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Proof
          </button>
          <button
            type="button"
            onClick={() => scrollTo('sites')}
            className="hover:text-neutral-950 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            Sites
          </button>
          <button
            type="button"
            onClick={() => scrollTo('faq')}
            className="hover:text-neutral-950 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            FAQ
          </button>
        </nav>

        <button
          type="button"
          onClick={onLaunchDefault}
          className="px-3.5 py-1.5 text-sm font-medium text-neutral-900 border border-neutral-300 hover:border-neutral-900 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          Open
        </button>
      </div>
    </header>
  );
}
