import { Hammer } from "lucide-react";
import { Card, EmptyState, PageHeader } from "../components/ui";

/** Temporary page for sections built in the next steps. */
export default function Placeholder({ title, text }: { title: string; text: string }) {
  return (
    <>
      <PageHeader title={title} />
      <Card><EmptyState icon={Hammer} title="Coming in the next step">{text}</EmptyState></Card>
    </>
  );
}
