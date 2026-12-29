import { kindText, productText, type Effect } from "@/lib/sil.effect";

const SHOWN = 3;

/** What can happen and which products it is about, right under the title. Every word comes from the record or from MITRE's CWE list. */
export function EffectView({ effect, heaviest = false, className = "" }: { effect: Effect; heaviest?: boolean; className?: string }) {
  const products = productText(effect, SHOWN);
  const kinds = effect.kinds.map((k) => <span key={k.id}>{kindText(k)} <a href={k.url} target="_blank" rel="noopener noreferrer" className="whitespace-nowrap text-brand underline underline-offset-4">{k.id}<span className="sr-only">, {k.name} (opens in a new window)</span></a> </span>);
  return (
    <div className={`space-y-2.5 text-[15px] leading-relaxed ${className}`}>
      <div>
        <p className="font-semibold">What can happen{heaviest && ", for the heaviest"}</p>
        {effect.says && <p className="break-words">{effect.says}</p>}
        {kinds.length > 0 && <p className={effect.says ? "mt-1 text-sm text-muted-foreground" : ""}>{kinds}</p>}
      </div>
      {products && (
        <div>
          <p className="font-semibold">Affected products</p>
          {effect.product_count > SHOWN
            ? <details><summary className="min-h-11 cursor-pointer list-none break-words underline decoration-dotted underline-offset-4 [&::-webkit-details-marker]:hidden">{products}</summary><p className="mt-1 text-sm break-words text-muted-foreground">{productText(effect, effect.products.length)}</p></details>
            : <p className="break-words">{products}</p>}
        </div>
      )}
    </div>
  );
}
