import { Compass } from "lucide-react";
import { Link } from "react-router-dom";
import { EmptyState } from "../components/EmptyState";

export function NotFound() {
  return (
    <div className="notfound">
      <div className="panel">
        <EmptyState
          icon={Compass}
          titleLevel={1}
          title="This page isn't on the watch floor"
          text="The address may be mistyped, or the record was moved. Head back to the shift brief to pick up where you left off."
          action={
            <Link to="/" className="btn btn--primary">
              Back to overview
            </Link>
          }
        />
      </div>
    </div>
  );
}
