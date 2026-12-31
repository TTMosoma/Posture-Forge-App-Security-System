import { Component, Input } from '@angular/core';

@Component({ selector: 'app-review', template: '<div>{{ review }}</div>' })
export class ReviewComponent {
  @Input() review = '';
}
