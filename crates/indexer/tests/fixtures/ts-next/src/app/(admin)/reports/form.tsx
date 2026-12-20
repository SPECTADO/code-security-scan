export default function Form({ html }: { html: string }) {
  async function save(data: FormData) {
    "use server";
    console.log(data);
  }
  return <form action={save}><div dangerouslySetInnerHTML={{ __html: html }} /></form>;
}
